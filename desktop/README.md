# The look of BloodLoss

Black, bone, and one red line that beats. This folder is the look of BloodLoss,
for Plasma 6, and any Plasma 6 desktop can wear it.

## What is here

| Folder | What it is |
|---|---|
| `look-and-feel/` | The Global Theme. It chooses everything below except the lock screen's package, sets up the panel and carries the welcome screen |
| `shell/` | The lock screen and the screen for leaving: a Plasma shell package that is Plasma's own desktop in all else |
| `color-schemes/` | The colours of programs |
| `desktoptheme/` | The Plasma style: panel, popups, tooltips, buttons, fields |
| `aurorae/` | The window frame: one thin line and a title bar |
| `plasmoids/` | Three widgets: the launcher (the red drop and its menu), the pulse (which draws the panel's box and line) and the clock |
| `wallpapers/` | The lungs, in six sizes. Every dot is a whole square, so it stays sharp |
| `konsole/` | Colours and a profile for the terminal |
| `icons/` | The icon theme "Blood", and the drop for the panel |
| `fontconfig/` | Which fonts to use when the three below are missing |
| `make-title-font.py` | Draws the tall letters of the leave screen from the login's Playfair |

The panel and programs use
[JetBrains Mono](https://github.com/JetBrains/JetBrainsMono) and
[Inter](https://github.com/rsms/inter), which are not here: install them
yourself. Both are free (OFL). The lock screen and the screen for leaving bring
their own fonts, with their licences, in `shell/`.

## Try it for one user

**This replaces your panels and your wallpaper.** Run it from this folder, in a
Plasma session:

```sh
data="${XDG_DATA_HOME:-$HOME/.local/share}"
conf="${XDG_CONFIG_HOME:-$HOME/.config}"
mkdir -p "$data/plasma" "$conf/fontconfig/conf.d"
cp -r look-and-feel desktoptheme plasmoids "$data/plasma/"
mkdir -p "$data/plasma/shells"
cp -r shell/org.levitateos.blood.shell "$data/plasma/shells/"
cp -r color-schemes aurorae wallpapers konsole icons "$data/"
cp fontconfig/75-blood.conf "$conf/fontconfig/conf.d/"

# Plasma ignores a theme's border width until this is off
kwriteconfig6 --file kwinrc --group org.kde.kdecoration2 --key BorderSizeAuto false
# the lock screen and the screen for leaving
kwriteconfig6 --file plasmashellrc --group Shell --key ShellPackage org.levitateos.blood.shell
plasma-apply-lookandfeel --apply org.levitateos.blood.desktop --resetLayout
```

Log out and in once, so that every program sees it. In Konsole, choose the
profile "Blood" yourself: a Global Theme cannot do that.

To go back:

```sh
kwriteconfig6 --file plasmashellrc --group Shell --key ShellPackage --delete
plasma-apply-lookandfeel --apply org.kde.breezedark.desktop --resetLayout
kwriteconfig6 --file kwinrc --group org.kde.kdecoration2 --key BorderSizeAuto --delete
```

Then log out and in. Do not remove the shell package while `ShellPackage`
still names it.

## The lock screen

A closed eye, a very large clock and the date. Press a key and the password
field is there, with what you typed already in it. Escape puts it away.

It unlocks the way Plasma's lock screen does: the same authentication, with
fingerprint, smartcard and the other methods where they are set up, the same
grace time, the media controls, the on-screen keyboard, the keyboard layout,
the battery, sleep, hibernate and switching users. The clock always shows 24
hours. The wallpaper chosen for the lock screen is not used.

Plasma 6 reads the lock screen and the screen for leaving from the shell
package named in `plasmashellrc`, not from the Global Theme. So BloodLoss has a
shell package of its own, which hands everything else to Plasma's desktop, and
no file of the system is replaced. Plasma keeps a panel layout for each shell
package: with this one named, your panels are the ones set up for it.

## Coming and going

The welcome screen is the same eye, open, with the line running along while the
desktop loads. With animations off it stands still.

The screen for logging out, restarting and shutting down has Plasma's actions,
warnings and countdown: a hand holds the line, and the button in red is what
happens when the countdown ends. Any key stops the countdown, Escape or a click
beside the buttons goes back.

## The launcher

Click the drop or press the Meta key, and type. Enter starts the program that is
marked, the arrows and Tab walk through the menu, Escape goes one step back.

- **Favourites** are Plasma's own. The menu starts with the file manager, Recipe,
  Recab, Recdirstat, a terminal, a browser, a text editor, the system monitor, a
  music player and a picture viewer, as far as they are installed. Right-click a
  program to add or remove it. Plasma's own launchers use the same list: if you
  already have favourites there, the menu shows those and adds none.
- **All programs**, at the bottom right, lists everything that is installed.
- **Search** asks the same sources as Plasma's search: programs, settings, files
  and whatever else is on in System Settings.
- **Opened last** shows files, as Plasma remembers them. Folders and websites are
  not in it.
- **Lock, sleep, log out, restart and shut down** are there when the system allows
  them to you.

On a bottom panel with the pulse the menu stands free above the line. On any
other panel it opens against the panel, as Plasma does it.

## The icons

Programs and folders are drawn in dots from 48 pixels up. Below that dots cannot
be read, so there everything is one thin line. The icons take the colour of the
text around them. Only `folder-red`, the red folder you can choose in Dolphin,
has a colour of its own; the other folder colours all give the bone folder.

The dots stay sharp at 48, 64, 80, 96, 112, 128, 192 and 256 pixels, on a normal
screen and at twice the scale. At other sizes or a scale such as 1.5 their edges
get soft.

Not everything has an icon here. What is missing comes from Breeze Dark, so that
theme must be installed: some settings pages, less common programs and actions.
Programs that bring their own icon keep it.

## The pulse

The top edge of the panel is one line. Its shape says what the system is doing.
Six shapes are drawn, but only two of them have something real behind them now:

- **at rest**: shown all the time.
- **no pulse**, a flat line: you turned the pulse off in the widget's settings.

"Your agent is working", "your agent asks", "B has changes" and "something went
wrong" have **no source yet**. Nothing in the system can switch them on. For a
picture you can set `previewState` in the widget's configuration to `work`,
`ask`, `changes` or `wrong`; leave it empty in use.

A small square walks over the line for 9 seconds and then stands still for 21,
because each step makes Plasma draw the panel again. It does not move at all
when animations are off, when the screen is locked, or when a window fills the
screen.

"root A" or "root B" is shown when the filesystem the computer runs from has
the label `ROOT_A` or `ROOT_B`. On every other computer nothing is shown.

The panel is 122 high: 50 for the beats, 50 for the panel, 22 empty below it.
The style leaves a bottom panel empty and the pulse widget draws it, so a bottom
panel without that widget has no ground.

## Inside programs

Programs use the Breeze widget style in Blood's colours.

## Licence

The same as this repository: MIT or Apache-2.0, as you like. Except: the lock
screen and the screen for leaving (`shell/`) are made from Plasma's own and keep
its licences, GPL-2.0-or-later and LGPL-2.0-or-later, as each file says. The
fonts in `shell/` are under the OFL.
