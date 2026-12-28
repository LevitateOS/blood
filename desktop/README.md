# The look of Blood OS, first stage

Black, bone, and one red line that beats. These are packages for KDE Plasma 6.
They were made and tried on Plasma 6.8. Blood OS itself cannot be installed
today; this folder is only its look, and any Plasma 6 desktop can wear it.

## What is here

| Folder | What it is |
|---|---|
| `look-and-feel/` | The Global Theme. It chooses everything below and sets up the panel |
| `color-schemes/` | The colours of programs |
| `desktoptheme/` | The Plasma style: panel, popups, tooltips, buttons, fields |
| `aurorae/` | The window frame: one thin line and a title bar |
| `plasmoids/` | Two widgets: the pulse (which draws the panel's box and line) and the clock |
| `wallpapers/` | The lungs, in six sizes. Every dot is a whole square, so it stays sharp |
| `konsole/` | Colours and a profile for the terminal |
| `icons/` | One icon, the drop. Not an icon theme |
| `fontconfig/` | Which fonts to use when the three below are missing |

The fonts are not here. Install them yourself; all three are free (OFL):
[JetBrains Mono](https://github.com/JetBrains/JetBrainsMono),
[Inter](https://github.com/rsms/inter) and
[Playfair](https://fonts.google.com/specimen/Playfair). This stage uses the first
two. Playfair is for the big clocks of the login and lock screens, later.

## Try it for one user

**This replaces your panels and your wallpaper.** Run it from this folder, in a
Plasma session:

```sh
data="${XDG_DATA_HOME:-$HOME/.local/share}"
conf="${XDG_CONFIG_HOME:-$HOME/.config}"
mkdir -p "$data/plasma" "$conf/fontconfig/conf.d"
cp -r look-and-feel desktoptheme plasmoids "$data/plasma/"
cp -r color-schemes aurorae wallpapers konsole icons "$data/"
cp fontconfig/75-blood.conf "$conf/fontconfig/conf.d/"

# Plasma ignores a theme's border width until this is off
kwriteconfig6 --file kwinrc --group org.kde.kdecoration2 --key BorderSizeAuto false
plasma-apply-lookandfeel --apply org.levitateos.blood.desktop --resetLayout
```

Log out and in once, so that every program sees it. In Konsole, choose the
profile "Blood" yourself: a Global Theme cannot do that.

To go back:

```sh
plasma-apply-lookandfeel --apply org.kde.breezedark.desktop --resetLayout
kwriteconfig6 --file kwinrc --group org.kde.kdecoration2 --key BorderSizeAuto --delete
```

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

## Not here yet

- the launcher menu: the drop opens Plasma's own
- the login and lock screens
- the icons, on the desktop, in the panel and in programs
- the look inside programs: they use Breeze, so buttons there have round corners

## Licence

The same as this repository: MIT or Apache-2.0, as you like.
