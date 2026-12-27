# Read-only multi-monitor scaling report. Changes nothing.
Add-Type -AssemblyName System.Windows.Forms
[System.Windows.Forms.Screen]::AllScreens | ForEach-Object {
  [pscustomobject]@{
    Device = $_.DeviceName
    Primary = $_.Primary
    Bounds = "$($_.Bounds.X),$($_.Bounds.Y) $($_.Bounds.Width)x$($_.Bounds.Height)"
    WorkingArea = "$($_.WorkingArea.Width)x$($_.WorkingArea.Height)"
  }
} | Format-Table -AutoSize
Write-Output "Virtual screen: $([System.Windows.Forms.SystemInformation]::VirtualScreen)"
Add-Type -Namespace Win32 -Name Dpi -MemberDefinition '[DllImport("user32.dll")] public static extern uint GetDpiForSystem();'
Write-Output "System DPI: $([Win32.Dpi]::GetDpiForSystem()) (96 = 100 percent). Record per-monitor scale from Windows Settings, then run the click checks in docs/SCALING.md."
