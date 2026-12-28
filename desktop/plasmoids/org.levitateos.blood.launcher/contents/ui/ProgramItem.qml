import QtQuick

import org.kde.kirigami as Kirigami
import org.kde.plasma.components as PC3

// One program, file or setting.
Item {
    id: item

    required property var model
    required property int index

    required property var launcher
    required property Item grid
    required property int text
    property bool tile: false
    property bool details: false
    property bool quietIcon: false
    property int pad: 14

    signal done

    readonly property bool current: grid.currentIndex === index
    readonly property string name: model.display ?? ""
    // Programs are written small, like everything you press. The names of
    // files, and what somebody typed, are never changed.
    readonly property bool isProgram: String(model.favoriteId ?? "").startsWith("applications:")

    Accessible.role: Accessible.ListItem
    Accessible.name: name
    Accessible.description: model.description ?? ""
    Accessible.focusable: true
    Accessible.onPressAction: run()

    function run() {
        if (grid.model.trigger(index, "", null)) {
            done();
        }
    }

    function openMenu(x, y) {
        const actions = [];
        const favourites = launcher.programs.favoritesModel;
        const id = model.favoriteId;
        if (id && isProgram) {
            const has = favourites.isFavorite(id);
            actions.push({
                text: has ? "Remove from favourites" : "Add to favourites",
                icon: has ? "list-remove" : "list-add",
                act: () => has ? favourites.removeFavorite(id) : favourites.addFavorite(id)
            });
        }
        const more = model.hasActionList ? [...(model.actionList ?? [])] : [];
        if (more.length > 0 && actions.length > 0) {
            actions.push({ type: "separator" });
        }
        const list = grid.model;
        const row = index;
        const finished = done;
        const prepare = each => Object.assign({}, each, {
            subActions: each.subActions?.map(prepare),
            act: () => {
                if (list.trigger(row, each.actionId, each.actionArgument)) {
                    finished();
                }
            }
        });
        actions.push(...more.map(prepare));
        if (actions.length > 0) {
            menu.open(item, actions, x, y);
        }
    }

    Keys.onReturnPressed: run()
    Keys.onEnterPressed: run()
    Keys.onSpacePressed: run()
    Keys.onMenuPressed: openMenu(24, height / 2)
    Keys.onPressed: event => {
        if (event.key === Qt.Key_F10 && event.modifiers & Qt.ShiftModifier) {
            openMenu(24, height / 2);
            event.accepted = true;
        }
    }

    ItemMenu {
        id: menu
    }

    Rectangle {
        // In the list of files only the one with the focus is marked.
        readonly property bool shown: item.quietIcon ? item.activeFocus || mouse.containsMouse : item.current

        anchors.fill: parent
        color: shown ? "#1b1615" : "transparent"
        border.width: shown ? 1 : 0
        border.color: item.activeFocus && item.current ? "#f1eeea" : item.quietIcon ? "#3b3533" : "#99938e"
    }

    Kirigami.Icon {
        id: icon

        readonly property int size: item.tile ? 96 : item.quietIcon ? 20 : 22

        width: size
        height: size
        roundToIconSize: false
        x: item.tile ? Math.round((item.width - size) / 2) : item.LayoutMirroring.enabled ? item.width - size - item.pad : item.pad
        y: Math.round(item.tile ? (item.height - size - 14 - label.height) / 2 : (item.height - size) / 2)
        source: item.model.decoration
        Kirigami.Theme.inherit: false
        Kirigami.Theme.textColor: item.quietIcon ? "#99938e" : "#f1eeea"
    }

    Text {
        id: label

        readonly property int room: item.width - item.pad - (item.quietIcon ? 4 : item.pad) - icon.width - 14

        x: item.tile ? 6 : item.LayoutMirroring.enabled ? item.width - item.pad - icon.width - 14 - width : item.pad + icon.width + 14
        y: Math.round(item.tile ? icon.y + icon.height + 14 : (item.height - height) / 2)
        width: item.tile ? item.width - 12 : item.details ? Math.min(implicitWidth, room * 0.6) : room
        text: item.name
        textFormat: Text.PlainText
        color: "#f1eeea"
        horizontalAlignment: item.tile ? Text.AlignHCenter : Text.AlignLeft
        wrapMode: item.tile ? Text.Wrap : Text.NoWrap
        maximumLineCount: item.tile && item.height >= 96 + 14 + 2 * implicitLine + 8 ? 2 : 1
        elide: item.isProgram || item.tile ? Text.ElideRight : Text.ElideMiddle
        font.family: "JetBrains Mono"
        font.pixelSize: item.text
        font.features: { "liga": 0, "calt": 0 }
        font.capitalization: item.isProgram ? Font.AllLowercase : Font.MixedCase

        readonly property int implicitLine: Math.ceil(item.text * 1.35)
    }

    Text {
        visible: item.details && width > item.text * 4
        x: item.LayoutMirroring.enabled ? item.pad : label.x + label.width + 18
        anchors.verticalCenter: parent.verticalCenter
        width: label.room - label.width - 18
        text: item.model.description || item.model.group || ""
        textFormat: Text.PlainText
        color: "#99938e"
        horizontalAlignment: Text.AlignRight
        elide: Text.ElideMiddle
        font.family: "JetBrains Mono"
        font.pixelSize: item.text - 1
        font.features: { "liga": 0, "calt": 0 }
    }

    MouseArea {
        id: mouse

        anchors.fill: parent
        hoverEnabled: true
        acceptedButtons: Qt.LeftButton | Qt.RightButton
        // Only a mouse that moves chooses. The menu may open, or its list
        // change, under one that lies still; that comes in as a move too.
        onPositionChanged: event => {
            const now = mapToItem(null, event.x, event.y);
            const last = item.launcher.pointer;
            if (last && (last.x !== now.x || last.y !== now.y)) {
                item.grid.choose(item.index);
            }
            item.launcher.pointer = now;
        }
        onClicked: event => {
            item.grid.choose(item.index);
            if (event.button === Qt.RightButton) {
                item.openMenu(event.x, event.y);
            } else {
                item.run();
            }
        }
    }

    PC3.ToolTip.text: name
    PC3.ToolTip.visible: label.truncated && mouse.containsMouse
    PC3.ToolTip.delay: Kirigami.Units.toolTipDelay
}
