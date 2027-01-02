# Guidelines for the web page

From Apple's thoughtful Human Interface Guidelines and Mozilla's excellent MDN Web Docs, read in December 2026 where a row names no other month. See
[`development.md`](development.md#the-web-page-follows-apple-and-mozilla).

| Guideline | What follows from it here |
|---|---|
| Apple, Dark Mode; MDN, `color-scheme`, `light-dark()` | The page follows the device's setting, without a switch of its own |
| Apple, Accessibility, Color; MDN, Use of color | Contrast of at least 4.5:1. Nothing is shown by color alone |
| Apple, Buttons | At least 44 points high, one prominent button in each card, because each card is a form of its own, labels that begin with a verb. "Restart" is not marked as destructive: no data is lost |
| Apple, Disclosure controls; MDN, `details`, `summary` | "Advanced options" is closed at first. Its label is plain text, because some browsers ignore a heading there |
| Apple, Focus and selection; MDN, `blur` | After "Use default", the focus goes to the control, or after a click or touch to the group around it |
| Apple, Alerts; MDN, `dialog` | A question only before what cannot simply be taken back. Its button names the action |
| Apple, Toggles; MDN, `fieldset` | Choices that are on or off by themselves are switches in a group |
| Apple, Pull-down buttons, Pop-up buttons, Menus; MDN, popover | A menu needs at least three actions. In the list of devices, each row has the same menu "Actions", also where fewer fit: then the eye finds it at the same place. Three dots: the action asks for more |
| Apple, Text fields, Text views, Entering data; MDN, `textarea`, `inputmode`, `spellcheck` | Several names go into a text area, one in each line. Usual values are filled in, passwords never |
| Apple, Password AutoFill; MDN, `autocomplete` | Password managers and phones can fill in passwords and codes |
| Apple, Offering help, Popovers; MDN, popover, `position-area`, `position-try-fallbacks` | Help is one or two sentences in a popover, not in `title`, which touch, keyboards and screen readers cannot rely on |
| Apple, Feedback, Loading, Writing; MDN, `status` role, `a` | A state is next to what it is about, and screen readers read out its changes. Links say what they do |
| Apple, Charts, Charting data | The same kind of value has the same color and scale. The limit of traffic shaping is a dashed line with a legend |
| Apple, Charts, Charting data, Pop-up buttons; MDN, Use of color | The tins of CAKE can be shown in separate graphs or as lines in one, chosen in a menu. In one graph, the color says which tin it is, so these four colors are others, and each line has its own dashes and a legend |
| MDN, `status` role, ARIA live regions | The arrow keys read the values of a graph aloud. The element for that is there from the beginning |
| MDN, `localStorage` | Only for how something is shown. Access can fail, and then the page works without it |
| MDN, Advanced form styling | `select` with `appearance: none`: Safari on a Mac makes its own much less high |
| MDN, `input type="email"` | One field for several addresses, which the router checks too |
| Apple, Writing, Alerts; MDN, `status` role (January 2027) | The list of monitoring keys says what it means that it is empty. A new key is shown once, in a dialog with a single button, which stays open when the session ends |
| Apple, Writing, Feedback, Alerts; MDN, `status` role (January 2027) | The certificate that a syslog server shows is kept apart from the one in use, until a button says that it is the same. What each router says about sending its logs changes in place |
| MDN, `aria-describedby`, `wrap`, `overflow-wrap` | "Changed" is read out with the control. A long SSH fingerprint breaks at the edge of a phone's screen |

Where the guidelines say nothing, or something else fits better:

- **Help on an iPhone** is a popover too, although Apple advises a sheet: a sheet would cover the setting that the text is about.
- **A closed section opens** when a setting in it is wrong, because an error that nobody sees helps nobody.
- **Several controls that are one setting** have one error message: the router does not say which of two numbers is wrong.
- **Asking for the password again** is a dialog with one field, which stays open after a wrong password.

A test checks in Chrome that every page fits into a window of 320 pixels (WCAG 2.2, 1.4.10). In December 2026, every page was also tried in
Firefox 155 and in WebKit 26.6, the engine of Safari.
