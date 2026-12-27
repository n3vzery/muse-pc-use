# Multi-monitor scaling test harness

Automated: gui geometry tests cover monitor crops and coordinate
mapping at 100, 125 and 150 percent with negative origins.
Manual real-hardware proof still required before claiming mixed
scaling verified: run scripts/scaling-check.ps1 on the PC, it
only reports monitors, DPI and virtual screen, changes nothing.
Then, per monitor, screenshot with monitor index, click a known
element by ui_tree id, click its center by coordinates, and
record pass or fail with scale percent in the issue. A pass
needs both element and coordinate clicks landing on target at
100, 125 and 150 percent on a two-monitor mixed setup.
