use std::process::Command;

#[cfg(target_os = "windows")]
use crate::NoConsoleSpawn;

// macOS/Linux dialog code paths pull strings from the message table; on
// Windows those functions are compiled out, so the import is cfg-gated to
// avoid an unused-import warning there.
#[cfg(not(windows))]
use crate::i18n::{Msg, t, tf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DialogResult {
    /// User clicked Allow button or pressed Enter
    Approved,
    /// User clicked Deny button
    Denied,
    /// User pressed Escape key or closed window
    EscCancelled,
    /// Countdown timer expired without user response
    TimedOut,
    /// Failed to spawn dialog process or unexpected exit code
    Error,
}

impl DialogResult {
    pub fn is_approved(&self) -> bool {
        matches!(self, Self::Approved)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Approved => "Approved",
            Self::Denied => "Denied",
            Self::EscCancelled => "EscCancelled",
            Self::TimedOut => "TimedOut",
            Self::Error => "Error",
        }
    }

    pub fn description(&self) -> &'static str {
        let l = crate::i18n::lang();
        match self {
            Self::Approved => l.pick(
                "用户在弹窗中确认允许执行",
                "User approved via confirmation dialog",
            ),
            Self::Denied => l.pick(
                "用户在弹窗中点击拒绝",
                "User denied via confirmation dialog",
            ),
            Self::EscCancelled => l.pick(
                "用户按下 Esc 键取消或关闭了弹窗",
                "User cancelled dialog with Esc or closed window",
            ),
            Self::TimedOut => l.pick(
                "弹窗倒计时超时自动拒绝",
                "Confirmation dialog timed out, auto-denied",
            ),
            Self::Error => l.pick(
                "弹窗进程异常或退出码错误",
                "Dialog process failed or returned error exit code",
            ),
        }
    }
}

pub struct GuiDialog;

impl GuiDialog {
    /// Joins a rule-provided reason with the offending command for display in
    /// the macOS/Linux dialogs. Structurally aligned with the Windows dialog:
    /// reason paragraph first, then a "Command: ..." labeled line (omitted
    /// when there is no command; the whole block reduces to reason only).
    #[cfg(not(windows))]
    fn join_reason_command(reason: &str, command: &str) -> String {
        if command.is_empty() {
            reason.to_string()
        } else {
            let cmd_line = format!("{}: {}", t(Msg::M006), command);
            if reason.is_empty() {
                cmd_line
            } else {
                format!("{}\n\n{}", reason, cmd_line)
            }
        }
    }

    /// Determines whether GUI dialog prompt is enabled (defaults to true).
    pub fn is_enabled(no_gui_flag: bool) -> bool {
        if no_gui_flag {
            return false;
        }

        // Check CI and test environments (truthy only: `CI=0` / `CI=false`
        // are explicit "not CI" markers used by some local shells).
        if crate::protocol::input::env_flag_true("CI")
            || crate::protocol::input::env_flag_true("HOOK_TEST_MODE")
        {
            return false;
        }

        // Check explicit environment disables
        if crate::protocol::input::env_flag_true("AI_HOOK_NO_GUI")
            || crate::protocol::input::env_flag_true("HOOK_NO_GUI")
        {
            return false;
        }
        if let Ok(val) = std::env::var("AI_HOOK_GUI") {
            let v = val.trim().to_ascii_lowercase();
            if v == "0" || v == "false" || v == "no" || v == "off" {
                return false;
            }
        }

        // Default is enabled!
        true
    }

    /// Upper bound for the countdown, in seconds.
    ///
    /// The value reaches PowerShell as `[int]$env:AI_HOOK_DLG_TIMEOUT`, and
    /// `[int]` is Int32 — a rule-supplied `timeout` near `u32::MAX` fails that
    /// conversion, the dialog script dies before it paints, and the confirm
    /// degrades to `DialogResult::Error` (still a deny, but the operator never
    /// sees the question). Clamping keeps the dialog reachable; an hour is far
    /// beyond any useful confirmation window anyway.
    pub const MAX_TIMEOUT: u32 = 3600;

    /// Clamps a caller-supplied timeout into `[1, MAX_TIMEOUT]`.
    pub fn clamp_timeout(secs: u32) -> u32 {
        secs.clamp(1, Self::MAX_TIMEOUT)
    }

    /// Resolves the GUI countdown timeout in seconds (default: 60).
    pub fn resolve_timeout(cli_timeout: Option<u32>) -> u32 {
        if let Some(to) = cli_timeout
            && to > 0
        {
            return Self::clamp_timeout(to);
        }
        if let Ok(val) = std::env::var("AI_HOOK_GUI_TIMEOUT")
            && let Ok(parsed) = val.trim().parse::<u32>()
            && parsed > 0
        {
            return Self::clamp_timeout(parsed);
        }
        if let Ok(val) = std::env::var("HOOK_GUI_TIMEOUT")
            && let Ok(parsed) = val.trim().parse::<u32>()
            && parsed > 0
        {
            return Self::clamp_timeout(parsed);
        }
        60
    }

    /// Prompts the user with a modern, high-aesthetic system-level GUI dialog.
    /// Returns true if the user clicks "Allow", false on "Deny" or timeout.
    pub fn confirm(
        title: &str,
        reason: &str,
        command: &str,
        agent: &str,
        timeout_sec: u32,
    ) -> bool {
        Self::confirm_detailed(title, reason, command, agent, timeout_sec).is_approved()
    }

    /// Prompts the user with a modern, high-aesthetic system-level GUI dialog.
    /// Returns a detailed DialogResult distinguishing Approved, Denied, EscCancelled, and TimedOut.
    pub fn confirm_detailed(
        title: &str,
        reason: &str,
        command: &str,
        _agent: &str,
        timeout_sec: u32,
    ) -> DialogResult {
        #[cfg(target_os = "windows")]
        {
            return Self::prompt_windows_wpf(title, reason, command, _agent, timeout_sec);
        }

        #[cfg(target_os = "macos")]
        {
            let body = Self::join_reason_command(reason, command);
            return Self::prompt_macos_native(title, &body, timeout_sec);
        }

        #[cfg(target_os = "linux")]
        {
            let body = Self::join_reason_command(reason, command);
            return Self::prompt_linux_native(title, &body, timeout_sec);
        }

        #[allow(unreachable_code)]
        DialogResult::Error
    }

    /// Waits for a dialog child process with a Rust-side watchdog deadline so a
    /// wedged helper (AV scan, frozen display server) cannot block indefinitely.
    fn wait_with_watchdog(
        mut child: std::process::Child,
        timeout_sec: u32,
    ) -> std::result::Result<std::process::ExitStatus, ()> {
        let budget = std::time::Duration::from_secs(u64::from(timeout_sec).saturating_add(15));
        let deadline = std::time::Instant::now() + budget;
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(_) => return Err(()),
            }
        }
    }

    #[cfg(target_os = "windows")]
    fn prompt_windows_wpf(
        title: &str,
        reason: &str,
        command: &str,
        agent: &str,
        timeout_sec: u32,
    ) -> DialogResult {
        const MAX_TITLE_CHARS: usize = 200;
        const MAX_TEXT_CHARS: usize = 6000;
        let sanitize = |s: &str, max: usize| -> String {
            let cleaned: String = s.chars().filter(|&c| c != '\0').collect();
            if cleaned.chars().count() <= max {
                cleaned
            } else {
                let mut clipped: String = cleaned.chars().take(max).collect();
                clipped.push_str("\n…(truncated/截断)");
                clipped
            }
        };
        let title = sanitize(title, MAX_TITLE_CHARS);
        let reason = sanitize(reason, MAX_TEXT_CHARS);
        let command = sanitize(command, MAX_TEXT_CHARS);
        let agent = sanitize(agent, 80);
        let ps_script = r###"
            param()
            # 0. Fast-bail in non-interactive environment (Session 0 or headless service)
            # Exit code 99 signals non-interactive/error (distinct from user actions 10..13).
            if (-not [Environment]::UserInteractive) {
                exit 99
            }
            Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

            # 1. System Theme Adaptive Detection (Windows Dark/Light mode)
            $isDark = $false
            $themeEnv = if ($env:AI_HOOK_THEME) { $env:AI_HOOK_THEME.Trim().ToLower() } else { "auto" }
            if ($themeEnv -eq "dark") {
                $isDark = $true
            } elseif ($themeEnv -eq "light") {
                $isDark = $false
            } else {
                try {
                    $themeVal = Get-ItemPropertyValue -Path "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name "AppsUseLightTheme" -ErrorAction SilentlyContinue
                    if ($themeVal -eq 0) { $isDark = $true }
                } catch {}
            }

            # 2. Modern Fluent Color Palettes
            if ($isDark) {
                $cardBg     = "#181825"
                $cardBorder = "#313244"
                $titleFg    = "#CDD6F4"
                $reasonFg   = "#BAC2DE"
                $badgeBg    = "#3A1A1A"
                $badgeFg    = "#F38BA8"
                $agentBg    = "#252636"
                $agentFg    = "#A6ADC8"
                $codeBg     = "#11111B"
                $codeBorder = "#313244"
                $codeFg     = "#89DCEB"
                $timerFg    = "#A6ADC8"
                $denyBg     = "#313244"
                $denyFg     = "#CDD6F4"
                $allowBg    = "#10B981"
                $allowFg    = "#FFFFFF"
                $shadowCol  = "#000000"
                $shadowOpa  = "0.45"
            } else {
                $cardBg     = "#FFFFFF"
                $cardBorder = "#E2E8F0"
                $titleFg    = "#0F172A"
                $reasonFg   = "#334155"
                $badgeBg    = "#FEF2F2"
                $badgeFg    = "#DC2626"
                $agentBg    = "#F1F5F9"
                $agentFg    = "#475569"
                $codeBg     = "#0F172A"
                $codeBorder = "#1E293B"
                $codeFg     = "#38BDF8"
                $timerFg    = "#64748B"
                $denyBg     = "#F1F5F9"
                $denyFg     = "#475569"
                $allowBg    = "#10B981"
                $allowFg    = "#FFFFFF"
                $shadowCol  = "#0F172A"
                $shadowOpa  = "0.18"
            }

            # 3. Locale-aware UI strings (language passed by the Rust side)
            $Zh = ($env:AI_HOOK_DLG_LANG -eq "zh")
            $BadgeText     = if ($Zh) { "安全门禁" } else { "Security Gate" }
            $AllowBtn      = if ($Zh) { "允许执行 (Enter)" } else { "Allow (Enter)" }
            $DenyBtn       = if ($Zh) { "拒绝 (Esc)" } else { "Deny (Esc)" }
            $CountdownFmt  = if ($Zh) { "剩余 {0} 秒自动拒绝" } else { "Auto-deny in {0}s" }
            $ReasonCmdFb   = if ($Zh) { "AI Agent 准备在当前工作区执行以下操作，请确认是否允许继续：" } else { "An AI agent is about to perform the following operation in your workspace. Allow it to continue?" }
            $ReasonLabel   = if ($Zh) { "授权原因" } else { "Reason" }
            $CmdLabel      = if ($Zh) { "命令" } else { "Command" }
            $ReasonNoneFb  = if ($Zh) { "AI Agent 发起了一项安全敏感操作，请确认是否授权继续执行。" } else { "An AI agent requested a security-sensitive operation. Do you authorize it?" }

            # 4. Parameters & Smart Empty-Reason Fallback
            $Title = if ($env:AI_HOOK_DLG_TITLE) { $env:AI_HOOK_DLG_TITLE } elseif ($Zh) { "操作安全授权确认" } else { "Security Authorization Required" }
            $RawReason = if ($env:AI_HOOK_DLG_REASON) { $env:AI_HOOK_DLG_REASON.Trim() } else { "" }
            $Command = if ($env:AI_HOOK_DLG_CMD) { $env:AI_HOOK_DLG_CMD } else { "" }
            $Agent = if ($env:AI_HOOK_DLG_AGENT) { $env:AI_HOOK_DLG_AGENT } else { "AI Agent" }
            $Timeout = if ($env:AI_HOOK_DLG_TIMEOUT) { [int]$env:AI_HOOK_DLG_TIMEOUT } else { 60 }

            $hasCommand = [bool]($Command -and $Command.Trim().Length -gt 0)
            $cmdVisibility = if ($hasCommand) { "Visible" } else { "Collapsed" }

            $effectiveReason = if ($RawReason.Length -gt 0) {
                $RawReason
            } elseif ($hasCommand) {
                $ReasonCmdFb
            } else {
                $ReasonNoneFb
            }

            function Escape-XamlAttr([string]$v) {
                $e = [System.Security.SecurityElement]::Escape($v)
                if ($e.StartsWith("{")) { return "{}" + $e }
                return $e
            }
            $safeTitle = Escape-XamlAttr $Title
            $safeAgent = Escape-XamlAttr $Agent

            # 4. Adaptive Modern Card XAML
            $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        ToolTip="Selectable text: drag to select, Ctrl+C to copy"
        Title="$safeTitle"
        Width="920"
        MaxWidth="920"
        SizeToContent="Height"
        MaxHeight="800"
        WindowStartupLocation="CenterScreen"
        Topmost="True"
        ResizeMode="NoResize"
        WindowStyle="None"
        AllowsTransparency="True"
        Background="Transparent"
        FontFamily="Segoe UI, Microsoft YaHei UI, -apple-system, sans-serif">
    <ScrollViewer VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled" Padding="0">
    <Border Background="$cardBg"
            BorderBrush="$cardBorder"
            BorderThickness="1"
            CornerRadius="16"
            Margin="24">
        <Border.Effect>
            <DropShadowEffect BlurRadius="26" ShadowDepth="4" Opacity="$shadowOpa" Color="$shadowCol"/>
        </Border.Effect>
        <Grid Margin="26,22,26,24">
            <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="Auto"/>
            </Grid.RowDefinitions>

            <!-- Row 0: Header with Vector Shield -->
            <Grid Grid.Row="0" Margin="0,0,0,16">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>
                
                <Border Background="$badgeBg" CornerRadius="7" Padding="8,5" Margin="0,0,10,0">
                    <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                        <Viewbox Width="13" Height="13" Margin="0,0,5,0">
                            <Path Fill="$badgeFg" Data="M12 1L3 5v6c0 5.55 3.84 10.74 9 12 5.16-1.26 9-6.45 9-12V5l-9-4zm0 2.18l7 3.12v4.7c0 4.67-3.13 8.94-7 10.08-3.87-1.14-7-5.41-7-10.08V6.3l7-3.12z"/>
                        </Viewbox>
                        <TextBlock Text="$BadgeText" FontWeight="Bold" Foreground="$badgeFg" FontSize="12"/>
                    </StackPanel>
                </Border>

                <TextBlock Grid.Column="1" Text="$safeTitle" FontSize="15" FontWeight="Bold" VerticalAlignment="Center" Foreground="$titleFg"/>

                <Border Grid.Column="2" Background="$agentBg" CornerRadius="7" Padding="9,4">
                    <TextBlock Text="$safeAgent" FontSize="11.5" FontWeight="SemiBold" Foreground="$agentFg"/>
                </Border>
            </Grid>

            <!-- Row 1: Reason label + text (selectable, auto-height up to MaxHeight) -->
            <StackPanel Grid.Row="1" Margin="0,0,0,16">
                <StackPanel Orientation="Horizontal" Margin="12,0,0,6">
                    <Border Width="3" Height="14" CornerRadius="1.5" Background="$timerFg" VerticalAlignment="Center" Margin="0,0,7,0"/>
                    <TextBlock Text="$ReasonLabel" FontSize="13" FontWeight="SemiBold" Foreground="$timerFg" VerticalAlignment="Center"/>
                </StackPanel>
                <RichTextBox x:Name="TxtReason" IsReadOnly="True" BorderThickness="0" Background="Transparent"
                             VerticalScrollBarVisibility="Auto" MaxHeight="280" Padding="10,2,14,0"
                             FontFamily="Segoe UI, Microsoft YaHei UI, sans-serif">
                    <FlowDocument PagePadding="0">
                        <Paragraph x:Name="ReasonPara" Margin="0" FontSize="13.5" Foreground="$reasonFg"/>
                    </FlowDocument>
                </RichTextBox>
            </StackPanel>

            <!-- Row 2: Command label + code block (collapsed completely if empty) -->
            <StackPanel Grid.Row="2" Visibility="$cmdVisibility" Margin="0,0,0,20">
                <StackPanel Orientation="Horizontal" Margin="12,0,0,6">
                    <Border Width="3" Height="14" CornerRadius="1.5" Background="$timerFg" VerticalAlignment="Center" Margin="0,0,7,0"/>
                    <TextBlock Text="$CmdLabel" FontSize="13" FontWeight="SemiBold" Foreground="$timerFg" VerticalAlignment="Center"/>
                </StackPanel>
                <Border Background="$codeBg" BorderBrush="$codeBorder" BorderThickness="1" CornerRadius="9" Padding="14,12" Margin="0">
                    <RichTextBox x:Name="TxtCmd" IsReadOnly="True" BorderThickness="0" Background="Transparent"
                                 FontFamily="Consolas, Cascadia Code, Courier New" VerticalScrollBarVisibility="Auto"
                                 HorizontalScrollBarVisibility="Auto" MaxHeight="200" Padding="10,4,14,6">
                        <FlowDocument PagePadding="0" PageWidth="700">
                            <Paragraph x:Name="CmdPara" Margin="0" FontSize="12.5" Foreground="$codeFg"/>
                        </FlowDocument>
                    </RichTextBox>
                </Border>
            </StackPanel>

            <!-- Row 3: Action Bar with Vector Clock -->
            <Grid Grid.Row="3">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="*"/>
                    <ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="Auto"/>
                </Grid.ColumnDefinitions>

                <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
                    <Viewbox Width="14" Height="14" Margin="0,0,6,0">
                        <Path Fill="$timerFg" Data="M12 2a10 10 0 1 0 10 10A10 10 0 0 0 12 2zm0 18a8 8 0 1 1 8-8 8 8 0 0 1-8 8zm.5-13h-1.2v6l5.2 3.1.6-1.1-4.6-2.7z"/>
                    </Viewbox>
                    <TextBlock Name="TxtCountdown" Text="" FontSize="12.5" Foreground="$timerFg" FontWeight="Medium" VerticalAlignment="Center"/>
                </StackPanel>

                <Button Name="BtnDeny" Grid.Column="1" Content="$DenyBtn" Margin="0,0,10,0" Width="105" Height="36"
                        Background="$denyBg" Foreground="$denyFg" FontWeight="SemiBold" FontSize="13"
                        BorderThickness="0" Cursor="Hand">
                    <Button.Resources>
                        <Style TargetType="Border">
                            <Setter Property="CornerRadius" Value="8"/>
                        </Style>
                    </Button.Resources>
                </Button>

                <Button Name="BtnAllow" Grid.Column="2" Content="$AllowBtn" Width="125" Height="36"
                        Background="$allowBg" Foreground="$allowFg" FontWeight="Bold" FontSize="13"
                        BorderThickness="0" Cursor="Hand">
                    <Button.Resources>
                        <Style TargetType="Border">
                            <Setter Property="CornerRadius" Value="8"/>
                        </Style>
                    </Button.Resources>
                </Button>
            </Grid>
        </Grid>
    </Border>
    </ScrollViewer>
</Window>
"@

            $reader = [System.Xml.XmlReader]::Create([System.IO.StringReader]::new($xaml))
            $win = [System.Windows.Markup.XamlReader]::Load($reader)

            $btnAllow = $win.FindName("BtnAllow")
            $btnDeny = $win.FindName("BtnDeny")
            $txtCountdown = $win.FindName("TxtCountdown")
            $txtCountdown.Text = $CountdownFmt -f $Timeout

            # Populate text as runtime objects (no XAML parsing -> no injection)
            $reasonRun = New-Object System.Windows.Documents.Run($effectiveReason)
            $win.FindName("ReasonPara").Inlines.Add($reasonRun)
            $cmdRun = New-Object System.Windows.Documents.Run($Command)
            $win.FindName("CmdPara").Inlines.Add($cmdRun)

            # Dynamic no-wrap: PageWidth tracks the widest line so short
            # commands show NO horizontal scrollbar while long lines stay
            # unwrapped and scrollable. 700 approximates the visible width of
            # the code box inside the 920px window.
            if ($hasCommand) {
                $longestLine = ($Command -split "`n" | Sort-Object Length -Descending | Select-Object -First 1)
                $doc = $win.FindName("TxtCmd").Document
                try {
                    $tf = New-Object System.Windows.Media.Typeface("Consolas, Cascadia Code, Courier New")
                    $ft = New-Object System.Windows.Media.FormattedText(
                        $longestLine,
                        [System.Globalization.CultureInfo]::CurrentUICulture,
                        [System.Windows.FlowDirection]::LeftToRight,
                        $tf, 12.5,
                        [System.Windows.Media.Brushes]::Black,
                        1.0)
                    $needed = [Math]::Ceiling($ft.Width) + 56
                    if ($needed -gt 700) { $doc.PageWidth = $needed } else { $doc.PageWidth = 660 }
                } catch {
                    # fallback: rough estimate if FormattedText is unavailable
                    $len = [Math]::Max(1, $longestLine.Length)
                    $doc.PageWidth = [Math]::Min(10000.0, $len * 7.5 + 56)
                }
            }

            # Dedicated exit codes so PowerShell runtime failures (exit 1) never
            # masquerade as user denial: 10=Approved, 11=Denied, 12=Esc/Closed, 13=TimedOut
            $result = 12

            $btnAllow.Add_Click({
                $script:result = 10
                $win.Close()
            })

            $btnDeny.Add_Click({
                $script:result = 11
                $win.Close()
            })

            $win.Add_PreviewKeyDown({
                param($s, $e)
                if ($e.Key -eq [System.Windows.Input.Key]::Escape) {
                    $script:result = 12
                    $win.Close()
                } elseif ($e.Key -eq [System.Windows.Input.Key]::Enter) {
                    $script:result = 10
                    $win.Close()
                }
            })

            $win.Add_MouseLeftButtonDown({
                param($s, $e)
                # Allow text selection inside the (read-only, selectable)
                # TextBoxes — only drag the window from non-text areas.
                # OriginalSource is often an inner template element, so walk
                # the visual tree to detect any ancestor TextBox.
                $src = $e.OriginalSource
                $inTextBox = $false
                while ($src -ne $null) {
                    if ($src -is [System.Windows.Controls.Primitives.TextBoxBase]) { $inTextBox = $true; break }
                    $src = [System.Windows.Media.VisualTreeHelper]::GetParent($src)
                }
                if (-not $inTextBox) { $win.DragMove() }
            })

            # Double-click inside text selects the whole paragraph for easy copy.
            $win.Add_PreviewMouseLeftButtonDown({
                param($s, $e)
                if ($e.ClickCount -ge 2) {
                    $src = $e.OriginalSource
                    while ($src -ne $null) {
                        if ($src -is [System.Windows.Controls.Primitives.TextBoxBase]) { $src.SelectAll(); break }
                        $src = [System.Windows.Media.VisualTreeHelper]::GetParent($src)
                    }
                }
            })

            $script:remaining = $Timeout
            $timer = New-Object System.Windows.Threading.DispatcherTimer
            $timer.Interval = [TimeSpan]::FromSeconds(1)
            $timer.Add_Tick({
                $script:remaining--
                $txtCountdown.Text = $CountdownFmt -f $script:remaining
                if ($script:remaining -le 0) {
                    $timer.Stop()
                    $script:result = 13
                    $win.Close()
                }
            })
            $timer.Start()

            $win.ShowDialog() | Out-Null
            $timer.Stop()
            exit $result
        "###;

        let child = Command::new("powershell.exe")
            .arg("-NoProfile")
            .arg("-NonInteractive")
            .arg("-ExecutionPolicy")
            .arg("Bypass")
            .arg("-Command")
            .arg(ps_script)
            // Hide the PowerShell console window (see NoConsoleSpawn): the
            // WPF dialog itself is unaffected.
            .no_console_window()
            .env("AI_HOOK_DLG_TITLE", title.as_str())
            .env("AI_HOOK_DLG_REASON", reason.as_str())
            .env("AI_HOOK_DLG_CMD", command.as_str())
            .env("AI_HOOK_DLG_AGENT", agent.as_str())
            .env("AI_HOOK_DLG_TIMEOUT", timeout_sec.to_string())
            .env(
                "AI_HOOK_DLG_LANG",
                if crate::i18n::lang().is_zh() {
                    "zh"
                } else {
                    "en"
                },
            )
            .spawn();

        match child
            .ok()
            .and_then(|c| Self::wait_with_watchdog(c, timeout_sec).ok())
        {
            Some(s) => match s.code() {
                Some(10) => DialogResult::Approved,
                Some(11) => DialogResult::Denied,
                Some(12) => DialogResult::EscCancelled,
                Some(13) => DialogResult::TimedOut,
                _ => DialogResult::Error,
            },
            None => DialogResult::Error,
        }
    }

    #[cfg(target_os = "macos")]
    fn prompt_macos_native(title: &str, body: &str, timeout_sec: u32) -> DialogResult {
        fn apple_escape(s: &str, max_chars: usize) -> String {
            let cleaned: String = s.chars().filter(|&c| c != '\0').take(max_chars).collect();
            cleaned
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace("\r\n", "\\n")
                .replace(['\n', '\r'], "\\n")
                .replace('\t', "\\t")
        }
        let clean_title = apple_escape(title, 200);
        let clean_body = apple_escape(body, 6000);
        let gate_title = t(Msg::M011);
        let timeout_hint = tf(Msg::M013, &[&timeout_sec.to_string()]);
        let allow_label = t(Msg::AllowWord);
        let deny_label = t(Msg::DenyWord);
        let expected = format!("button returned:{}", allow_label);
        let script = format!(
            "display dialog \"{}\n\n{}\n\n{}\" with title \"{}\" buttons {{\"{}\", \"{}\"}} default button \"{}\" cancel button \"{}\" with icon caution giving up after {}",
            clean_title,
            clean_body,
            timeout_hint,
            gate_title,
            deny_label,
            allow_label,
            deny_label,
            deny_label,
            timeout_sec
        );

        let Ok(mut child) = Command::new("osascript")
            .arg("-e")
            .arg(&script)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
        else {
            return DialogResult::Error;
        };

        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let out_h = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(mut p) = stdout_pipe {
                use std::io::Read;
                let _ = p.read_to_string(&mut s);
            }
            s
        });
        let err_h = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(mut p) = stderr_pipe {
                use std::io::Read;
                let _ = p.read_to_string(&mut s);
            }
            s
        });

        let Ok(status) = Self::wait_with_watchdog(child, timeout_sec) else {
            return DialogResult::Error;
        };
        let stdout = out_h.join().unwrap_or_default();
        let stderr = err_h.join().unwrap_or_default();

        if stdout.contains("gave up:true") {
            DialogResult::TimedOut
        } else if stdout.contains(expected.as_str()) {
            DialogResult::Approved
        } else if stdout.contains(&format!("button returned:{}", deny_label)) {
            DialogResult::Denied
        } else if stderr.contains("User canceled") || stderr.contains("(-128)") {
            DialogResult::EscCancelled
        } else if stderr.contains("No user interaction allowed") || !status.success() {
            DialogResult::Error
        } else {
            DialogResult::Denied
        }
    }

    #[cfg(target_os = "linux")]
    fn prompt_linux_native(title: &str, body: &str, timeout_sec: u32) -> DialogResult {
        let clean = |s: &str, max: usize| -> String {
            s.chars().filter(|&c| c != '\0').take(max).collect()
        };
        let title = clean(title, 200);
        let body = clean(body, 6000);
        let gate_title = t(Msg::M011);
        let question = format!("{}\n\n{}", body, t(Msg::M012));
        let timeout_note = tf(Msg::M013, &[&timeout_sec.to_string()]);

        // Try zenity modern GTK dialog first; `--no-markup` prevents Pango XML
        // parse errors on commands containing `&&`, `<`, or `>`.
        if let Ok(child) = Command::new("zenity")
            .arg("--question")
            .arg("--no-markup")
            .arg(format!("--title={}: {}", gate_title, title))
            .arg(format!("--text={}\n\n{}", question, timeout_note))
            .arg(format!("--timeout={}", timeout_sec))
            .arg("--default-cancel")
            .spawn()
            && let Ok(s) = Self::wait_with_watchdog(child, timeout_sec)
        {
            match s.code() {
                Some(0) => return DialogResult::Approved,
                Some(5) => return DialogResult::TimedOut,
                Some(1) => return DialogResult::Denied,
                _ => {
                    // Exit 255 / non-standard code (e.g. missing DISPLAY) -> fall through
                }
            }
        }

        // kdialog fallback with Rust-side watchdog as well as coreutils `timeout`.
        let kdialog_child = Command::new("timeout")
            .arg(timeout_sec.to_string())
            .arg("kdialog")
            .arg("--title")
            .arg(gate_title)
            .arg("--yesno")
            .arg(format!("{}\n\n{}", question, timeout_note))
            .spawn();

        match kdialog_child
            .ok()
            .and_then(|c| Self::wait_with_watchdog(c, timeout_sec).ok())
        {
            Some(s) => match s.code() {
                Some(0) => DialogResult::Approved,
                Some(1) => DialogResult::Denied,
                Some(124) => DialogResult::TimedOut,
                _ => DialogResult::Error,
            },
            None => DialogResult::Error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DialogResult;

    /// Fail-closed contract for the confirmation dialog.
    ///
    /// Only an explicit `Approved` may authorize a tool call. Every other
    /// outcome -- deny, Esc, countdown expiry, or a dialog that failed to spawn
    /// -- must block. This is the single most safety-critical predicate in the
    /// engine: because the host may auto-approve a protocol `ask` without ever
    /// showing it to a human (WorkBuddy Desktop's `parseHookOutput` has no ask
    /// branch), a timeout that resolves to "approved" degrades every guard rule
    /// into a silent no-op. A regression here is invisible in normal testing --
    /// the dialog still appears and still disappears on schedule -- so the
    /// predicate is pinned by an explicit assertion instead of being inferred
    /// from the `matches!` expression alone.
    #[test]
    fn only_explicit_approval_authorizes() {
        assert!(DialogResult::Approved.is_approved());
        assert!(!DialogResult::Denied.is_approved());
        assert!(!DialogResult::EscCancelled.is_approved());
        assert!(!DialogResult::TimedOut.is_approved());
        assert!(!DialogResult::Error.is_approved());
    }
}
