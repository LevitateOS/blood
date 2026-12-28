import QtQuick
import QtQuick.Templates as T

// Programs as tiles with a big icon, or as lines with a small one.
GridView {
    id: view

    required property var launcher
    required property int text
    property int cell: 48
    property bool tiles: false
    // Beside the name, what it is.
    property bool details: false
    property int columns: tiles ? Math.max(1, Math.round((width + 6) / (170 + Math.max(0, text - 16) * 5))) : 1

    // Somebody chose a program with the arrows or the mouse. Until then the
    // first one stays chosen, also when better results push in above it.
    property bool chosen: false

    signal leave
    signal done

    // The space between tiles belongs to the cell; the last one hangs over.
    readonly property int between: tiles ? 6 : 0
    anchors.rightMargin: -between
    anchors.bottomMargin: -between

    cellWidth: Math.floor((width - (bar.visible ? bar.width + 8 : 0)) / columns)
    cellHeight: cell
    clip: true
    currentIndex: 0
    highlightFollowsCurrentItem: false
    boundsBehavior: Flickable.StopAtBounds
    keyNavigationEnabled: true
    activeFocusOnTab: count > 0
    Accessible.role: Accessible.List

    T.ScrollBar.vertical: T.ScrollBar {
        id: bar
        implicitWidth: 4
        hoverEnabled: true
        minimumSize: 0.08
        contentItem: Rectangle {
            color: bar.pressed || bar.hovered ? "#99938e" : "#3b3533"
        }
        visible: Math.ceil(view.count / view.columns) * view.cellHeight > view.height + view.between
    }

    function choose(index) {
        chosen = true;
        currentIndex = index;
    }

    function toStart() {
        chosen = false;
        currentIndex = 0;
        positionViewAtBeginning();
    }

    // The focus comes here from the search field, which works on the current
    // program already: go on from there.
    function enter(steps) {
        if (count === 0) {
            return;
        }
        chosen = true;
        if (currentIndex < 0) {
            currentIndex = 0;
        } else if (currentIndex + steps < count) {
            currentIndex += steps;
        }
        forceActiveFocus(Qt.TabFocusReason);
    }

    function run(index) {
        if (index >= 0 && index < count && model.trigger(index, "", null)) {
            done();
        }
    }

    Keys.onUpPressed: event => {
        event.accepted = currentIndex < columns;
        if (event.accepted) {
            leave();
        }
    }
    Keys.onPressed: event => {
        const page = columns * Math.max(1, Math.floor(height / cellHeight));
        switch (event.key) {
        case Qt.Key_PageDown:
            currentIndex = Math.min(count - 1, currentIndex + page);
            break;
        case Qt.Key_PageUp:
            currentIndex = Math.max(0, currentIndex - page);
            break;
        case Qt.Key_Home:
            currentIndex = 0;
            break;
        case Qt.Key_End:
            currentIndex = count - 1;
            break;
        default:
            return;
        }
        event.accepted = true;
    }
    onCurrentIndexChanged: {
        if (!chosen && currentIndex !== 0 && count > 0) {
            currentIndex = 0;
        }
        positionViewAtIndex(currentIndex, GridView.Contain);
    }
    onActiveFocusChanged: if (activeFocus) {
        chosen = true;
    }

    delegate: ProgramItem {
        width: view.cellWidth - view.between
        height: view.cellHeight - view.between
        text: view.text
        grid: view
        launcher: view.launcher
        tile: view.tiles
        details: view.details
        onDone: view.done()
    }
}
