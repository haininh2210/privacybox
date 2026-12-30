# by_claude
# Counts the texts an ordinary program can read from a window through Windows accessibility. Only for the blank test profiles.
param([int]$Id)
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$c = New-Object Windows.Automation.PropertyCondition ([Windows.Automation.AutomationElement]::ProcessIdProperty), $Id
$tops = [Windows.Automation.AutomationElement]::RootElement.FindAll('Children', $c)
"windows visible to accessibility: $($tops.Count)"
foreach ($t in $tops) {
  $all = $t.FindAll('Descendants', [Windows.Automation.Condition]::TrueCondition)
  $names = @($all | % { $_.Current.Name } | ? { $_ })
  "  '$($t.Current.Name)': $($all.Count) elements, $($names.Count) with text; first: $(($names | select -First 6) -join ' | ')"
}
# by_claude
