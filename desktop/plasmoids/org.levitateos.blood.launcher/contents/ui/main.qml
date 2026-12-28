import QtQuick
import QtQuick.Layouts
import QtQuick.Window

import org.kde.kirigami as Kirigami
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.plasmoid
import org.kde.plasma.private.kicker as Kicker

// The red drop and its menu. Programs, favourites, search, files and session
// actions all come from the same models as Plasma's own launcher.
PlasmoidItem {
    id: root

    readonly property bool vertical: Plasmoid.formFactor === PlasmaCore.Types.Vertical
    // The panel of Blood stands free of the screen's edge, and so does the menu.
    readonly property bool inBloodPanel: Plasmoid.location === PlasmaCore.Types.BottomEdge
        && (Plasmoid.containment?.applets ?? []).some(each => each.pluginName === "org.levitateos.blood.pulse")

    readonly property alias programs: programs
    readonly property alias search: search
    readonly property alias recent: recent
    // Every installed program of the menu, in one alphabetical list.
    property QtObject everything: null

    // Where the mouse was last seen in the menu.
    property var pointer: null

    Plasmoid.icon: "blood-drop"
    Plasmoid.backgroundHints: PlasmaCore.Types.NoBackground
    toolTipMainText: "Launcher"
    toolTipSubText: ""
    preferredRepresentation: compactRepresentation

    // What the drawing shows, each with the programs that can fill the place.
    // The first one that is installed is taken; a place without one is left out.
    readonly property var firstFavourites: [
        ["org.kde.dolphin.desktop"],
        ["org.levitateos.recipe.desktop"],
        ["org.levitateos.recab.desktop"],
        ["org.levitateos.disk.desktop"],
        ["org.kde.konsole.desktop"],
        ["org.mozilla.firefox.desktop", "firefox.desktop", "firefox-esr.desktop", "org.kde.falkon.desktop", "chromium-browser.desktop", "chromium.desktop", "google-chrome.desktop"],
        ["org.kde.kwrite.desktop", "org.kde.kate.desktop"],
        ["org.kde.plasma-systemmonitor.desktop"],
        ["org.kde.elisa.desktop", "org.kde.juk.desktop"],
        ["org.kde.gwenview.desktop", "org.kde.koko.desktop"]
    ]

    function chooseFirstFavourites() {
        if (Plasmoid.configuration.favouritesChosen) {
            return;
        }
        // Favourites are shared with Plasma's own launchers: keep the ones
        // somebody already has.
        if (programs.favoritesModel.count === 0) {
            for (const choices of firstFavourites) {
                const before = installed.count;
                for (const name of choices) {
                    if (installed.count === before) {
                        installed.addFavorite("applications:" + name);
                    }
                }
            }
            programs.favoritesModel.portOldFavorites(installed.favorites);
        }
        Plasmoid.configuration.favouritesChosen = true;
    }

    Kicker.RootModel {
        id: programs

        autoPopulate: false
        appletInterface: root
        appNameFormat: 0
        flat: true
        sorted: true
        showSeparators: false
        showAllApps: true
        showAllAppsCategorized: false
        showTopLevelItems: true
        showRecentApps: false
        showRecentDocs: false
        showPowerSession: false
        showFavoritesPlaceholder: false

        onRefreshed: root.everything = modelForRow(0)
        Component.onCompleted: {
            favoritesModel.initForClient("org.levitateos.blood.launcher.favorites.instance-" + Plasmoid.id);
            refresh();
            root.chooseFirstFavourites();
        }
    }

    // Takes only programs that are there.
    Kicker.SimpleFavoritesModel {
        id: installed
    }

    Kicker.RunnerModel {
        id: search

        appletInterface: root
        mergeResults: true
        favoritesModel: programs.favoritesModel
    }

    Kicker.RecentUsageModel {
        id: recent

        shownItems: Kicker.RecentUsageModel.OnlyDocs
        favoritesModel: programs.favoritesModel
    }

    compactRepresentation: MouseArea {
        id: button

        property bool wasOpen: false

        Layout.minimumWidth: root.vertical ? 0 : 46
        Layout.maximumWidth: root.vertical ? Infinity : 46
        Layout.minimumHeight: root.vertical ? 46 : 0
        Layout.maximumHeight: root.vertical ? 46 : Infinity

        Accessible.name: "Launcher"
        Accessible.role: Accessible.ButtonMenu
        Accessible.onPressAction: root.expanded = !root.expanded

        onPressed: wasOpen = root.expanded
        onClicked: root.expanded = !wasOpen

        // Where the menu is held. Plasma keeps the same distance to the edge of
        // the screen and to what it is held by; this lets the first be 24 and
        // the second 2, as drawn.
        Item {
            id: hold

            readonly property QtObject popup: root.fullRepresentationItem?.Window.window ?? null

            width: parent.width
            height: 1

            onPopupChanged: place()
            Connections {
                target: root
                function onExpandedChanged() {
                    hold.place();
                }
                function onInBloodPanelChanged() {
                    hold.place();
                }
            }

            function place() {
                if (popup && root.inBloodPanel && "margin" in popup && "visualParent" in popup) {
                    y = button.mapFromItem(null, 0, 22).y;
                    popup.floating = true;
                    popup.margin = 24;
                    popup.visualParent = hold;
                }
            }
        }

        Kirigami.Icon {
            anchors.centerIn: parent
            width: Math.min(32, parent.width, parent.height)
            height: width
            source: "blood-drop"
        }
    }

    fullRepresentation: Menu {
        launcher: root
    }

    Component.onCompleted: Plasmoid.activationTogglesExpanded = true
}
