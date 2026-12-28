// One panel at the bottom. It is 122 high: 50 for the beats, 50 for the panel
// itself, 22 empty below it. The pulse widget draws the box and the line.
var panel = new Panel;
panel.location = "bottom";
panel.height = 122;
panel.floating = false;
panel.hiding = "none";

panel.addWidget("org.levitateos.blood.launcher");

// The gap of the drawing between the drop and the first program.
var gap = panel.addWidget("org.kde.plasma.panelspacer");
gap.currentConfigGroup = ["General"];
gap.writeConfig("expanding", false);
gap.writeConfig("length", 3);

var tasks = panel.addWidget("org.kde.plasma.icontasks");
tasks.currentConfigGroup = ["General"];
tasks.writeConfig("launchers", ["preferred://filemanager", "applications:org.kde.konsole.desktop"]);
tasks.writeConfig("iconSpacing", 0);
tasks.writeConfig("fill", false);

panel.addWidget("org.kde.plasma.panelspacer");
panel.addWidget("org.levitateos.blood.pulse");


var tray = panel.addWidget("org.kde.plasma.systemtray");
tray.currentConfigGroup = ["General"];
tray.writeConfig("scaleIconsToFit", false);
tray.writeConfig("iconSpacing", 6);

panel.addWidget("org.levitateos.blood.clock");
