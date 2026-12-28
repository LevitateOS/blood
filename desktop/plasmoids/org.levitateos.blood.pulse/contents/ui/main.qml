import QtQuick
import QtQuick.Layouts
import QtQuick.Shapes
import QtQuick.Window

import org.kde.kirigami as Kirigami
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.plasma5support as P5Support
import org.kde.plasma.plasmoid
import org.kde.plasma.workspace.dbus as DBus
import org.kde.taskmanager as TaskManager

import "trace.js" as Trace

// The panel of Blood: one box, whose top edge is the pulse. In the panel this
// widget itself is only as wide as its words ("root A"); the box and the line
// are drawn over the whole panel, behind and in front of the other widgets.
PlasmoidItem {
    id: root

    // rest, work, ask, changes, wrong or none.
    // Only rest and none (you turned it off) have a real source today. The
    // others are shown when previewState asks for them, which is for pictures.
    readonly property string pulseState: {
        const preview = Plasmoid.configuration.previewState;
        if (preview in Trace.states) {
            return preview;
        }
        return Plasmoid.configuration.pulse ? "rest" : "none";
    }
    readonly property var look: Trace.states[pulseState]

    // "A" or "B", from the label of the filesystem the computer runs from.
    // Empty on a system that has no two roots, and then nothing is shown.
    property string runningRoot: ""

    readonly property string otherRoot: ({ "A": "B", "B": "A" })[runningRoot] ?? "the other root"

    readonly property color black: "#0a0909"
    readonly property color chosen: "#2a2120"
    readonly property color grey: "#99938e"
    readonly property color bone: "#f1eeea"
    readonly property color blood: "#dc2440"
    readonly property color loudRed: "#ff4a60"

    preferredRepresentation: fullRepresentation
    Plasmoid.backgroundHints: PlasmaCore.Types.NoBackground
    toolTipMainText: runningRoot ? "This computer runs from root " + runningRoot : ""

    P5Support.DataSource {
        id: ask
        engine: "executable"
        connectedSources: ["findmnt -no LABEL /"]
        onNewData: (source, data) => {
            const found = /^ROOT_([AB])$/.exec((data["stdout"] ?? "").trim());
            root.runningRoot = found ? found[1] : "";
            disconnectSource(source);
        }
    }

    fullRepresentation: Item {
        id: words

        readonly property string said: [root.runningRoot ? "root " + root.runningRoot : "", root.look.words.replace("%1", root.otherRoot)].filter(w => w).join("  ")

        Layout.minimumWidth: said ? text.implicitWidth + 12 : 1
        Layout.preferredWidth: Layout.minimumWidth
        Layout.maximumWidth: Layout.minimumWidth

        // The item that fills the whole panel, found by walking up. Anywhere
        // else (a window for testing) the widget draws in its own space.
        readonly property Item panel: {
            for (let item = words.parent; item; item = item.parent) {
                if (item.layoutManager !== undefined) {
                    return item;
                }
            }
            return words;
        }

        Text {
            id: text
            anchors.verticalCenter: parent.verticalCenter
            anchors.horizontalCenter: parent.horizontalCenter
            text: words.said
            textFormat: Text.PlainText
            color: root.look.loud === "red" ? root.loudRed : root.look.loud === "bone" ? root.bone : root.grey
            font.family: "JetBrains Mono"
            font.pixelSize: 15
            font.features: { "liga": 0, "calt": 0 }
        }

        PanelBox {
            parent: words.panel
            anchors.fill: parent
            z: -1
            fill: root.black
            line: root.grey
            chosen: root.chosen
            panel: words.panel
        }

        PulseLine {
            id: line
            parent: words.panel
            anchors.fill: parent
            anchors.leftMargin: 24
            anchors.rightMargin: 24
            z: 1
            look: root.look
            answers: root.pulseState === "changes"
            red: root.blood
            bone: root.bone
            awake: Kirigami.Units.longDuration > 1 && !lock.locked && fullScreen.count === 0
        }

        Item {
            id: lock

            property bool locked: false

            DBus.SignalWatcher {
                busType: DBus.BusType.Session
                service: "org.freedesktop.ScreenSaver"
                path: "/ScreenSaver"
                iface: "org.freedesktop.ScreenSaver"

                function dbusActiveChanged(active) {
                    lock.locked = active;
                }
            }
        }

        // Counts the full-screen windows on this screen that are not minimised.
        Item {
            id: fullScreen

            property int count: 0

            TaskManager.VirtualDesktopInfo { id: desktops }
            TaskManager.ActivityInfo { id: activities }

            Instantiator {
                model: TaskManager.TasksModel {
                    filterByScreen: true
                    filterByVirtualDesktop: true
                    filterByActivity: true
                    filterMinimized: true
                    screenGeometry: Qt.rect(words.Screen.virtualX, words.Screen.virtualY, words.Screen.width, words.Screen.height)
                    virtualDesktop: desktops.currentDesktop
                    activity: activities.currentActivity
                    groupMode: TaskManager.TasksModel.GroupDisabled
                }
                delegate: QtObject {
                    id: window

                    required property var model
                    readonly property bool covers: model.IsFullScreen === true

                    onCoversChanged: fullScreen.count += covers ? 1 : -1
                    Component.onDestruction: if (covers) {
                        fullScreen.count -= 1;
                    }
                }
            }
        }
    }
}
