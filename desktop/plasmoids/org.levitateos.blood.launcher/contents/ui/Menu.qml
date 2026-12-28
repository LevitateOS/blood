import QtQuick
import QtQuick.Layouts
import QtQuick.Window

import org.kde.coreaddons as KCoreAddons
import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PC3
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.plasmoid
import org.kde.plasma.private.kicker as Kicker

// The menu of the drop. Everything is measured in the size of the text, so
// that it still fits when somebody chose bigger letters.
FocusScope {
    id: menu

    required property var launcher

    readonly property bool searching: field.text.trim() !== ""
    property bool showsEverything: false
    // The list in use, and the one Enter works on while the field has the focus.
    readonly property ProgramGrid list: searching ? results : showsEverything ? everything : favourites
    // Enter was pressed before the answer to the last letter was there.
    property bool runWhenFound: false

    readonly property color black: "#0a0909"
    readonly property color line: "#3b3533"
    readonly property color grey: "#99938e"
    readonly property color softBone: "#c9c4bf"
    readonly property color bone: "#f1eeea"

    readonly property int text: Math.max(9, Kirigami.Theme.defaultFont.pixelSize)
    readonly property int row: Math.max(32, text * 3)
    readonly property int tile: 96 + 14 + 2 * Math.ceil(text * 1.35) + 14
    readonly property int least: 96 + 14 + Math.ceil(text * 1.4) + 8

    // What is left of the screen, with a little air.
    readonly property rect screen: launcher.availableScreenRect
    readonly property int most: launcher.inBloodPanel ? Screen.height - 122 - 24 - 16
        : (screen.height > 0 ? screen.height : Screen.height) - 24
    readonly property int widest: (screen.width > 0 ? screen.width : Screen.width) - 64

    Layout.preferredWidth: Math.min(widest, 964 + Math.max(0, text - 16) * 30)
    Layout.preferredHeight: Math.min(most, 16 + field.height + 18 + 3 * Math.max(174, tile + 6) - 6 + 18 + foot.height - 2)
    Layout.minimumWidth: Layout.preferredWidth
    Layout.minimumHeight: Layout.preferredHeight
    Layout.maximumWidth: Math.max(Layout.preferredWidth, widest)
    Layout.maximumHeight: Math.max(Layout.preferredHeight, most)

    focus: true
    LayoutMirroring.enabled: Application.layoutDirection === Qt.RightToLeft
    LayoutMirroring.childrenInherit: true

    function begin() {
        field.clear();
        showsEverything = false;
        runWhenFound = false;
        launcher.pointer = null;
        for (const each of [favourites, everything, results]) {
            each.toStart();
        }
        recents.currentIndex = 0;
        field.forceActiveFocus(Qt.ShortcutFocusReason);
    }

    function close() {
        launcher.expanded = false;
    }

    function run() {
        if (searching && launcher.search.querying) {
            runWhenFound = true;
        } else {
            list.run(list.currentIndex);
        }
    }

    Connections {
        target: menu.launcher
        function onExpandedChanged() {
            menu.begin();
        }
    }
    Component.onCompleted: begin()

    Connections {
        target: menu.launcher.search
        function onQueryFinished() {
            if (menu.runWhenFound) {
                menu.runWhenFound = false;
                results.run(0);
            }
        }
        function onRequestUpdateQuery(query) {
            field.text = query;
        }
    }

    // Escape goes one step back: out of the search, out of the long list, out.
    Keys.onEscapePressed: {
        if (field.text !== "") {
            field.clear();
            field.forceActiveFocus();
        } else if (showsEverything) {
            showsEverything = false;
            field.forceActiveFocus();
        } else {
            close();
        }
    }
    // Letters go to the search, wherever the focus is.
    Keys.onPressed: event => {
        if (field.activeFocus || event.modifiers & (Qt.ControlModifier | Qt.AltModifier | Qt.MetaModifier)) {
            return;
        }
        if (event.key === Qt.Key_Backspace) {
            field.forceActiveFocus();
            field.remove(field.length - 1, field.length);
            event.accepted = true;
        } else if (event.text.length > 0 && event.text.charCodeAt(0) > 32 && event.text.charCodeAt(0) !== 127) {
            field.forceActiveFocus();
            field.insert(field.length, event.text);
            event.accepted = true;
        }
    }

    component Words: Text {
        textFormat: Text.PlainText
        color: menu.bone
        elide: Text.ElideRight
        font.family: "JetBrains Mono"
        font.pixelSize: menu.text
        font.features: { "liga": 0, "calt": 0 }
    }

    component Sign: Kirigami.Icon {
        implicitWidth: 20
        implicitHeight: 20
        roundToIconSize: false
        Kirigami.Theme.inherit: false
        Kirigami.Theme.textColor: menu.grey
    }

    component Lines: Rectangle {
        color: menu.line
    }

    // A quiet button with one line icon: the session actions, "all programs".
    component Quiet: PC3.AbstractButton {
        id: quiet

        property color letters: menu.softBone
        property int gap: 10
        property bool alone: false

        implicitHeight: Math.max(44, menu.text * 2.75)
        implicitWidth: alone ? implicitHeight : wide
        readonly property real wide: words.implicitWidth + sign.implicitWidth + gap + leftPadding + rightPadding
        leftPadding: 14
        rightPadding: 14
        activeFocusOnTab: true
        Accessible.name: text

        Keys.onReturnPressed: click()
        Keys.onEnterPressed: click()

        background: Rectangle {
            color: quiet.hovered || quiet.down || quiet.visualFocus ? "#1b1615" : "transparent"
            border.width: quiet.visualFocus ? 1 : 0
            border.color: menu.bone
        }
        contentItem: Item {
            Sign {
                id: sign
                anchors.verticalCenter: parent.verticalCenter
                x: quiet.alone ? (parent.width - width) / 2 : quiet.mirrored ? parent.width - width : 0
                source: quiet.icon.name
                implicitWidth: 18
                implicitHeight: 18
                Kirigami.Theme.textColor: quiet.letters
            }
            Words {
                id: words
                anchors.left: sign.right
                anchors.leftMargin: quiet.gap
                anchors.right: parent.right
                anchors.verticalCenter: parent.verticalCenter
                visible: !quiet.alone
                text: quiet.text
                color: quiet.letters
                font.capitalization: Font.AllLowercase
            }
        }

        PC3.ToolTip.text: text
        PC3.ToolTip.visible: alone && (hovered || visualFocus)
        PC3.ToolTip.delay: Kirigami.Units.toolTipDelay
    }

    // ---- the search field

    PC3.TextField {
        id: field

        anchors { left: parent.left; right: parent.right; top: parent.top }
        anchors.margins: 16
        height: Math.max(56, menu.text * 3.5)
        leftPadding: menu.LayoutMirroring.enabled ? 16 : 50
        rightPadding: menu.LayoutMirroring.enabled ? 50 : 16
        focus: true
        color: menu.bone
        font.family: "JetBrains Mono"
        font.pixelSize: menu.text + 1
        placeholderText: "type to find a program, a file or a setting"
        placeholderTextColor: menu.grey
        inputMethodHints: Qt.ImhNoPredictiveText
        Accessible.name: "Find a program, a file or a setting"
        Accessible.role: Accessible.EditableText
        Accessible.searchEdit: true

        background: Rectangle {
            color: menu.black
            border.width: 1
            border.color: menu.grey

            Sign {
                anchors.verticalCenter: parent.verticalCenter
                anchors.left: parent.left
                anchors.leftMargin: 17
                source: "edit-find"
            }
        }

        onTextChanged: {
            menu.runWhenFound = false;
            menu.launcher.search.query = text.trim();
            results.toStart();
        }

        Keys.onReturnPressed: menu.run()
        Keys.onEnterPressed: menu.run()
        Keys.onDownPressed: menu.list.enter(menu.list.columns)
        Keys.onRightPressed: event => {
            event.accepted = text === "";
            if (event.accepted) {
                menu.list.enter(1);
            }
        }
    }

    // ---- programs, or what was found

    Item {
        id: middle

        anchors { left: parent.left; right: parent.right; top: field.bottom; bottom: foot.top }
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        anchors.topMargin: 18
        anchors.bottomMargin: 18

        Item {
            id: left

            anchors { left: parent.left; top: parent.top; bottom: parent.bottom }
            width: menu.searching ? parent.width : side.x - 20

            component Place: ProgramGrid {
                anchors.fill: parent
                launcher: menu.launcher
                text: menu.text
                visible: menu.list === this
                focus: visible
                onLeave: field.forceActiveFocus()
                onDone: menu.close()
            }

            Place {
                id: favourites
                Accessible.name: "Favourites"
                tiles: true
                model: menu.launcher.programs.favoritesModel
                // Three rows of the drawing; on a low screen closer together.
                cell: Math.max(menu.least + 6, Math.min(Math.max(174, menu.tile + 6), Math.floor((height + 6) / 3)))
            }
            Place {
                id: everything
                Accessible.name: "All programs"
                model: menu.launcher.everything
                cell: menu.row
                columns: 2
            }
            Place {
                id: results
                Accessible.name: "What was found"
                model: menu.searching && menu.launcher.search.count > 0 ? menu.launcher.search.modelForRow(0) : null
                cell: menu.row
                details: true
            }

            Words {
                anchors.centerIn: parent
                width: Math.min(parent.width - 40, menu.text * 34)
                wrapMode: Text.Wrap
                horizontalAlignment: Text.AlignHCenter
                lineHeight: 1.4
                color: menu.grey
                visible: menu.list.count === 0 && !(menu.searching && menu.launcher.search.querying)
                text: menu.searching ? "nothing found for " + field.text.trim()
                    : menu.showsEverything ? "no programs"
                    : "no favourites. Open all programs, right-click one and add it."
            }
        }

        Item {
            id: side

            anchors { right: parent.right; top: parent.top; bottom: parent.bottom }
            width: Math.min(parent.width * 0.36, 236 + Math.max(0, menu.text - 16) * 12)
            visible: !menu.searching

            Lines {
                width: 1
                height: parent.height
            }

            Words {
                id: heading
                x: menu.LayoutMirroring.enabled ? parent.width - width - 25 : 25
                y: 14
                width: parent.width - 25
                height: Math.ceil(font.pixelSize * 1.35)
                text: "opened last"
                color: menu.grey
                font.pixelSize: menu.text - 1
            }

            ListView {
                id: recents

                readonly property int room: Math.floor((everythingButton.y - y) / menu.row)

                anchors { left: parent.left; right: parent.right; top: heading.bottom }
                anchors.topMargin: 14
                anchors.leftMargin: 9
                height: Math.max(0, room) * menu.row
                interactive: false
                clip: true
                keyNavigationEnabled: false
                activeFocusOnTab: visible && count > 0
                visible: count > 0 && room > 0
                model: menu.launcher.recent
                currentIndex: 0
                highlightFollowsCurrentItem: false
                Accessible.role: Accessible.List
                Accessible.name: "Opened last"

                function choose(index) {
                    currentIndex = index;
                }

                Keys.onUpPressed: currentIndex = Math.max(0, currentIndex - 1)
                Keys.onDownPressed: currentIndex = Math.min(currentIndex + 1, Math.min(room, count) - 1)
                Keys.onLeftPressed: menu.list.enter(0)

                delegate: ProgramItem {
                    width: ListView.view.width
                    height: menu.row
                    text: menu.text
                    grid: recents
                    launcher: menu.launcher
                    quietIcon: true
                    pad: 15
                    onDone: menu.close()
                }
            }

            Words {
                x: heading.x
                anchors.top: heading.bottom
                anchors.topMargin: 14
                width: parent.width - 25
                height: menu.row
                verticalAlignment: Text.AlignVCenter
                visible: recents.count === 0
                text: "no files yet"
                color: menu.softBone
            }

            Quiet {
                id: everythingButton

                anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
                anchors.leftMargin: 9
                leftPadding: 15
                rightPadding: 6
                gap: 14
                letters: menu.bone
                text: menu.showsEverything ? "favourites" : "all programs"
                icon.name: menu.showsEverything ? "go-previous" : "applications-all"
                onClicked: {
                    menu.showsEverything = !menu.showsEverything;
                    everything.toStart();
                    menu.list.enter(0);
                }
                Keys.onLeftPressed: menu.list.enter(0)
                Keys.onUpPressed: if (recents.visible) {
                    recents.forceActiveFocus(Qt.BacktabFocusReason);
                }
            }
        }
    }

    // ---- who you are, and the ways to leave

    Item {
        id: foot

        anchors { left: parent.left; right: parent.right; bottom: parent.bottom }
        anchors.leftMargin: 16
        anchors.rightMargin: 16
        anchors.bottomMargin: -2
        height: 13 + leaving.height

        Lines {
            width: parent.width
            height: 1
        }

        KCoreAddons.KUser {
            id: person
        }

        Sign {
            id: face
            anchors.left: parent.left
            anchors.leftMargin: 8
            anchors.verticalCenter: leaving.verticalCenter
            source: "user-identity"
        }
        Words {
            anchors.left: face.right
            anchors.leftMargin: 12
            anchors.right: leaving.left
            anchors.rightMargin: 12
            anchors.verticalCenter: leaving.verticalCenter
            text: person.fullName || person.loginName
        }

        // Only the actions this computer allows are in this model.
        Kicker.SystemModel {
            id: session
        }
        Instantiator {
            id: allowed

            property var actions: ({})

            model: session
            delegate: QtObject {
                required property int index
                required property var model
            }
            onObjectAdded: (index, object) => {
                actions[object.model.favoriteId] = object;
                actionsChanged();
            }
            onObjectRemoved: (index, object) => {
                for (const id in actions) {
                    if (actions[id] === object) {
                        delete actions[id];
                    }
                }
                actionsChanged();
            }
        }

        Row {
            id: leaving

            property real needed: 0

            y: 13
            anchors.right: parent.right

            function measure() {
                let sum = 0;
                for (let i = 0; i < buttons.count; i++) {
                    sum += buttons.itemAt(i)?.wide ?? 0;
                }
                needed = sum;
            }

            Repeater {
                id: buttons

                model: ["lock-screen", "suspend", "logout", "reboot", "shutdown"].filter(id => id in allowed.actions)
                onCountChanged: leaving.measure()

                Quiet {
                    required property string modelData
                    required property int index
                    readonly property QtObject what: allowed.actions[modelData] ?? null

                    text: what?.model.display ?? ""
                    icon.name: what?.model.decoration ?? ""
                    // Icons alone when the words do not fit beside a name.
                    alone: leaving.needed > foot.width - menu.text * 8
                    onWideChanged: leaving.measure()
                    onClicked: {
                        menu.close();
                        session.trigger(what.index, "", null);
                    }
                    Keys.onLeftPressed: buttons.itemAt(index - 1)?.forceActiveFocus(Qt.BacktabFocusReason)
                    Keys.onRightPressed: buttons.itemAt(index + 1)?.forceActiveFocus(Qt.TabFocusReason)
                }
            }
        }
    }
}
