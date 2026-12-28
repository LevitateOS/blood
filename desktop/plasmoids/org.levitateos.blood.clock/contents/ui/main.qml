import QtQuick
import QtQuick.Layouts

import org.kde.kirigami as Kirigami
import org.kde.plasma.clock
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.plasmoid
import org.kde.plasma.workspace.calendar as PlasmaCalendar

PlasmoidItem {
    id: root

    readonly property string time: Qt.locale().toString(clock.dateTime, Qt.locale().timeFormat(Locale.ShortFormat))

    Plasmoid.backgroundHints: PlasmaCore.Types.NoBackground
    toolTipMainText: Qt.locale().toString(clock.dateTime, Locale.LongFormat)
    preferredRepresentation: compactRepresentation

    Clock {
        id: clock
    }

    compactRepresentation: MouseArea {
        Layout.minimumWidth: digits.implicitWidth + 12
        Layout.preferredWidth: Layout.minimumWidth

        Accessible.name: root.time
        Accessible.role: Accessible.Button

        property bool wasOpen: false
        onPressed: wasOpen = root.expanded
        onClicked: root.expanded = !wasOpen

        Text {
            id: digits
            anchors.centerIn: parent
            text: root.time
            textFormat: Text.PlainText
            color: "#f1eeea"
            font.family: "JetBrains Mono"
            font.pixelSize: 18
            font.weight: Font.Medium
        }
    }

    fullRepresentation: PlasmaCalendar.MonthView {
        Layout.preferredWidth: 428
        Layout.preferredHeight: 356
        Layout.minimumWidth: Kirigami.Units.gridUnit * 14
        Layout.minimumHeight: Kirigami.Units.gridUnit * 14

        today: clock.dateTime
    }
}
