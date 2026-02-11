import json
import sys
from pathlib import Path
from urllib import request

from PyQt5 import QtCore, QtWidgets

API_BASE = "http://localhost:8000/api.php"
SETTINGS_PATH = Path(__file__).with_name("settings.json")


class Settings:
    def __init__(self):
        self.data = {"theme": "light", "last_username": ""}
        self.load()

    def load(self) -> None:
        if SETTINGS_PATH.exists():
            self.data.update(json.loads(SETTINGS_PATH.read_text(encoding="utf-8")))

    def save(self) -> None:
        SETTINGS_PATH.write_text(json.dumps(self.data, indent=2), encoding="utf-8")


class MessengerApp(QtWidgets.QWidget):
    def __init__(self):
        super().__init__()
        self.settings = Settings()
        self.token = None
        self.setWindowTitle("Messengerium Touch")
        self.resize(540, 620)

        self.username_input = QtWidgets.QLineEdit(self.settings.data.get("last_username", ""))
        self.username_input.setPlaceholderText("Username / phone")
        self.password_input = QtWidgets.QLineEdit()
        self.password_input.setEchoMode(QtWidgets.QLineEdit.Password)
        self.password_input.setPlaceholderText("Password")

        self.login_button = QtWidgets.QPushButton("Sign in")
        self.login_button.clicked.connect(self.login)
        self.logout_button = QtWidgets.QPushButton("Log out")
        self.logout_button.clicked.connect(self.logout)

        self.chat_id_input = QtWidgets.QLineEdit()
        self.chat_id_input.setPlaceholderText("Chat ID")
        self.message_input = QtWidgets.QPlainTextEdit()
        self.message_input.setPlaceholderText("Write a message")
        self.send_button = QtWidgets.QPushButton("Send")
        self.send_button.clicked.connect(self.send_message)

        self.theme_select = QtWidgets.QComboBox()
        self.theme_select.addItems(["light", "dark"])
        self.theme_select.setCurrentText(self.settings.data.get("theme", "light"))
        self.theme_select.currentTextChanged.connect(self.apply_theme)

        self.output = QtWidgets.QPlainTextEdit()
        self.output.setReadOnly(True)

        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(QtWidgets.QLabel("Authentication"))
        layout.addWidget(self.username_input)
        layout.addWidget(self.password_input)
        row = QtWidgets.QHBoxLayout()
        row.addWidget(self.login_button)
        row.addWidget(self.logout_button)
        layout.addLayout(row)
        layout.addWidget(QtWidgets.QLabel("Chat"))
        layout.addWidget(self.chat_id_input)
        layout.addWidget(self.message_input)
        layout.addWidget(self.send_button)
        layout.addWidget(QtWidgets.QLabel("Theme"))
        layout.addWidget(self.theme_select)
        layout.addWidget(QtWidgets.QLabel("Response"))
        layout.addWidget(self.output)

        self.apply_theme(self.theme_select.currentText())

    def apply_theme(self, theme: str) -> None:
        self.settings.data["theme"] = theme
        self.settings.save()
        if theme == "dark":
            self.setStyleSheet("background:#0f172a;color:#e2e8f0;")
        else:
            self.setStyleSheet("")

    def api_request(self, action: str, payload: dict) -> dict:
        data = json.dumps({"action": action, **payload}).encode()
        req = request.Request(f"{API_BASE}?action={action}", data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        with request.urlopen(req, timeout=10) as response:
            return json.loads(response.read().decode())

    def login(self) -> None:
        try:
            payload = {
                "username": self.username_input.text(),
                "password": self.password_input.text(),
                "device_name": "PyQt5",
                "device_type": "desktop",
                "remember_me": True,
            }
            data = self.api_request("auth.login", payload)
            if data.get("ok"):
                self.token = data.get("token")
                self.settings.data["last_username"] = payload["username"]
                self.settings.save()
            self.output.setPlainText(json.dumps(data, indent=2))
        except Exception as error:  # noqa: BLE001
            self.output.setPlainText(f"Login failed: {error}")

    def logout(self) -> None:
        if not self.token:
            self.output.setPlainText("No session token")
            return
        data = self.api_request("auth.logout", {})
        self.token = None
        self.output.setPlainText(json.dumps(data, indent=2))

    def send_message(self) -> None:
        try:
            payload = {
                "chat_id": int(self.chat_id_input.text() or 0),
                "message_type": "text",
                "body": self.message_input.toPlainText(),
            }
            data = self.api_request("message.send", payload)
            self.output.setPlainText(json.dumps(data, indent=2))
        except Exception as error:  # noqa: BLE001
            self.output.setPlainText(f"Send failed: {error}")


def main() -> None:
    app = QtWidgets.QApplication(sys.argv)
    window = MessengerApp()
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
