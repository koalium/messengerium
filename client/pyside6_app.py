import json
import sys
from dataclasses import dataclass
from urllib import request

from PySide6 import QtCore, QtWidgets


API_BASE = "http://localhost:8000/api.php"


@dataclass
class Session:
    token: str | None = None


class MessengerWindow(QtWidgets.QWidget):
    def __init__(self):
        super().__init__()
        self.session = Session()
        self.setWindowTitle("Messengerium Desktop")
        self.resize(420, 520)

        self.username_input = QtWidgets.QLineEdit()
        self.username_input.setPlaceholderText("Username or phone")
        self.password_input = QtWidgets.QLineEdit()
        self.password_input.setEchoMode(QtWidgets.QLineEdit.Password)
        self.password_input.setPlaceholderText("Password")
        self.login_button = QtWidgets.QPushButton("Login")
        self.login_button.clicked.connect(self.login)

        self.chat_id_input = QtWidgets.QLineEdit()
        self.chat_id_input.setPlaceholderText("Chat ID")
        self.message_input = QtWidgets.QPlainTextEdit()
        self.message_input.setPlaceholderText("Type a message")
        self.send_button = QtWidgets.QPushButton("Send Message")
        self.send_button.clicked.connect(self.send_message)

        self.output = QtWidgets.QPlainTextEdit()
        self.output.setReadOnly(True)

        layout = QtWidgets.QVBoxLayout(self)
        layout.addWidget(QtWidgets.QLabel("Login"))
        layout.addWidget(self.username_input)
        layout.addWidget(self.password_input)
        layout.addWidget(self.login_button)
        layout.addSpacing(12)
        layout.addWidget(QtWidgets.QLabel("Send Message"))
        layout.addWidget(self.chat_id_input)
        layout.addWidget(self.message_input)
        layout.addWidget(self.send_button)
        layout.addSpacing(12)
        layout.addWidget(QtWidgets.QLabel("API Response"))
        layout.addWidget(self.output)

    def request_api(self, action: str, payload: dict) -> dict:
        data = json.dumps({"action": action, **payload}).encode()
        req = request.Request(f"{API_BASE}?action={action}", data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        if self.session.token:
            req.add_header("Authorization", f"Bearer {self.session.token}")
        with request.urlopen(req, timeout=10) as response:
            return json.loads(response.read().decode())

    def login(self):
        try:
            payload = {
                "username": self.username_input.text(),
                "password": self.password_input.text(),
            }
            data = self.request_api("auth.login", payload)
            if data.get("ok"):
                self.session.token = data.get("token")
            self.output.setPlainText(json.dumps(data, indent=2))
        except Exception as error:  # noqa: BLE001
            self.output.setPlainText(f"Login failed: {error}")

    def send_message(self):
        try:
            payload = {
                "chat_id": int(self.chat_id_input.text() or 0),
                "message_type": "text",
                "body": self.message_input.toPlainText(),
            }
            data = self.request_api("message.send", payload)
            self.output.setPlainText(json.dumps(data, indent=2))
        except Exception as error:  # noqa: BLE001
            self.output.setPlainText(f"Send failed: {error}")


def main() -> None:
    app = QtWidgets.QApplication(sys.argv)
    window = MessengerWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
