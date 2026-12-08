"""Erreurs HTTP du SOC au format du guide (2.1) : { "error": "CODE", "message": "..." }"""


class SocError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
