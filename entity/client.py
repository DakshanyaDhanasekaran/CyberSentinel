from entity.validation import check_id, check_text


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
        self._client_id = check_id(value, "ClientID")

    @property
    def company_name(self):
        return self._company_name

    @company_name.setter
    def company_name(self, value):
        self._company_name = check_text(value, "CompanyName", 100)

    def __str__(self):
        return f"Client {self._client_id}: {self._company_name}"