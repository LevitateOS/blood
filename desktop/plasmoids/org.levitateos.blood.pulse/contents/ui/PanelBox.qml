import QtQuick

import org.kde.plasma.plasmoid

// Black ground with a thin line left, right and below. The top edge is the pulse.
Item {
    id: box

    property color fill
    property color line
    property color chosen
    // The panel's own item, which knows where every widget is.
    property Item panel

    Rectangle {
        x: 24
        y: parent.height - 72
        width: parent.width - 48
        height: 50
        color: box.fill

        Rectangle { width: 1; height: parent.height; color: box.line }
        Rectangle { width: 1; height: parent.height; anchors.right: parent.right; color: box.line }
        Rectangle { width: parent.width; height: 1; anchors.bottom: parent.bottom; color: box.line }
    }

    Repeater {
        model: Plasmoid.containment?.applets ?? []

        // The ground behind a widget whose popup is open.
        Rectangle {
            id: ground

            required property var modelData
            readonly property Item widget: box.panel.itemFor ? box.panel.itemFor(modelData) : null
            // Widgets that show everything in the panel count as open all the time.
            readonly property bool open: (widget?.expanded ?? false) && widget.preferredRepresentation !== widget.fullRepresentation
            readonly property real extra: ["org.levitateos.blood.launcher", "org.kde.plasma.kickoff"].includes(modelData.pluginName) ? 9 : 0

            visible: open
            y: box.height - 71
            height: 45
            color: box.chosen
            onOpenChanged: if (open) {
                x = widget.mapToItem(box, 0, 0).x - extra;
                width = widget.width + 2 * extra;
            }

            // The task manager asks for the whole height of the panel, which
            // here includes the empty space for the beats. Keep it in the box.
            function keepInBox() {
                if (modelData.constraintHints & Plasmoid.CanFillArea) {
                    modelData.constraintHints = Plasmoid.NoHint;
                }
            }
            Component.onCompleted: keepInBox()
            Connections {
                target: ground.modelData
                function onConstraintHintsChanged() {
                    ground.keepInBox();
                }
            }
        }
    }
}
