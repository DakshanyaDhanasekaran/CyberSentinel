class Client:
    """One customer company (a row of the Client table). No database code here."""

    def __init__(self, client_id=0, company_name=""):
        self._client_id = 0
        self._company_name = ""
        if client_id:
            self.client_id = client_id
        if company_name:
            self.company_name = company_name

    @property
    def client_id(self):
        return self._client_id

    @client_id.setter
    def client_id(self, value):
        if not isinstance(value, int) or value < 0:
            raise ValueError("ClientID must be a whole number, zero or more")
        self._client_id = value

    @property
    def company_name(self):
        return self._company_name

    @company_name.setter
    def company_name(self, value):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("CompanyName cannot be empty")
        if len(value) > 100:
            raise ValueError("CompanyName cannot be longer than 100 characters")
        self._company_name = value.strip()

    def __str__(self):
        return f"Client {self._client_id}: {self._company_name}"