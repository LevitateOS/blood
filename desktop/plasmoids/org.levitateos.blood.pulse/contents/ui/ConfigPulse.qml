import QtQuick.Controls as QQC2
import org.kde.kcmutils as KCM
import org.kde.kirigami as Kirigami

KCM.SimpleKCM {
    property alias cfg_pulse: pulse.checked

    Kirigami.FormLayout {
        QQC2.CheckBox {
            id: pulse
            text: "The pulse"
        }
    }
}
