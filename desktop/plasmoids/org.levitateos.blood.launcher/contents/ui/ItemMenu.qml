import QtQuick

import org.kde.plasma.extras as PlasmaExtras

// The right-click menu: favourites first, then what the program itself offers.
QtObject {
    id: root

    property var current: null

    function open(item, actions, x, y) {
        current?.destroy();
        current = menuOf.createObject(item, { visualParent: item });
        fill(current, actions);
        current.open(x, y);
    }

    function fill(menu, actions) {
        for (const each of actions) {
            const entry = entryOf.createObject(menu, {
                text: each.text ?? "",
                icon: each.icon ?? "",
                separator: each.type === "separator",
                section: each.type === "title",
                enabled: each.type !== "title" && (each.enabled ?? true),
                act: each.act ?? null
            });
            if (each.subActions) {
                fill(menuOf.createObject(entry, { visualParent: entry.action }), each.subActions);
            }
            menu.addMenuItem(entry);
        }
    }

    readonly property Component menuOf: Component {
        PlasmaExtras.Menu {}
    }
    readonly property Component entryOf: Component {
        PlasmaExtras.MenuItem {
            property var act

            onClicked: act?.()
        }
    }
}
