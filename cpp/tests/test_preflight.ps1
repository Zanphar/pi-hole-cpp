# Preflight for the Windows installer tests.
# Copyright (C) 2026 Pi-hole, LLC
# Licensed under the EUPL 1.2 - see LICENSE
#
# An interrupted run leaves a private service, a temporary root or a test
# firewall rule behind, and the tests that follow then fail in ways that look
# like product bugs (a service that "already exists", a check that cannot see a
# missing rule, a port still held by a stray FTL). Report those leftovers here,
# with the command that removes each one, instead of letting them surface later.
#
# This test changes nothing: it lists what it finds and fails. It needs no
# elevation, but an elevated shell sees services that a restricted one cannot.

$problems = @()

# The tests create private services next to the real zanhole-FTL one.
$strayServices = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -like 'zanhole-FTL-*' -or
    ($_.Name -like 'pihole-*' -and $_.Name -ne 'pihole-FTL')
})
foreach ($service in $strayServices) {
    $problems += ("service {0} ({1}): sc.exe stop {0} && sc.exe delete {0}" -f
        $service.Name, $service.Status)
}

# Every installer test works in its own zan-hole-* directory under %TEMP%.
$strayRoots = @(Get-ChildItem -LiteralPath $env:TEMP -Directory -Filter 'zan-hole-*' `
        -ErrorAction SilentlyContinue)
foreach ($root in $strayRoots) {
    $problems += ("temporary root {0}: remove it once no test is running" -f $root.FullName)
}

# firewall_real creates and removes rules under this prefix.
$strayRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
    $_.DisplayName -like 'Zan-hole firewall test*'
})
foreach ($rule in $strayRules) {
    $problems += ("firewall rule '{0}': netsh advfirewall firewall delete rule name=`"{0}`"" -f
        $rule.DisplayName)
}

if ($problems.Count -gt 0) {
    Write-Host 'FAIL: leftovers from an earlier run would break the tests that follow:'
    foreach ($problem in $problems) {
        Write-Host "  $problem"
    }
    Write-Host 'Remove them and run the suite again; each test cleans up after itself when it finishes.'
    exit 1
}

Write-Host 'No leftover test services, temporary roots or firewall rules.'
exit 0
