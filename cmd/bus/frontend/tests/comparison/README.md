# English fingerprint trial

Run `npm run trial` in the Bus frontend after installing its dependencies.
Open `tests/dist/kamune-comparison.html` locally. The standalone page uses
the Bus comparison display and synthetic EnglishV1 text. It has no Wails
bindings, remote resources, storage, live keys or approval capability.

Use a single build per study. Assign blocks across participants and
conditions to cover all 16 blocks per condition. Include actual screen
reader users, keyboard navigation, narrow displays and RTL layouts.
The checkboxes describe the setup. They do not enable assistive software.
Check that the labels and sentence boundaries are announced and that
copying preserves all four lines in order. For the TUI and external daemon
clients, also check the real terminal and the user interface consuming
`verify_peer`, including a narrow terminal and an RTL locale.

Have participants compare both directions. Avoid coaching them on where
differences occur. Allow breaks between comparisons. Record block number,
display width, assistive software and aggregate results before reloading.
Count abandoned attempts separately from unseen items. Record a closed
window or withdrawal separately since the page cannot observe it afterward.
Combine counts by condition using the completed match and difference
denominators. Keep times per decision and flag those reaching the live
two-minute limit. The offline exercise does not enforce that deadline.

The automated tests check presentation inputs, case coverage and scoring.
Human results and review are still required by RFC006 §9 and RFC007
before client verification can be enabled.
