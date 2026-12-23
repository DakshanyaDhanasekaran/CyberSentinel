from entity.validation import check_id, check_text


class Analyst:
    """One security analyst (a row of the Analyst table)."""

    def __init__(self, analyst_id=None, first_name=None, last_name=None, email=None):
        self._analyst_id = 0
        self._first_name = ""
        self._last_name = ""
        self._email = ""
        if analyst_id is not None:
            self.analyst_id = analyst_id
        if first_name is not None:
            self.first_name = first_name
        if last_name is not None:
            self.last_name = last_name
        if email is not None:
            self.email = email

    @property
    def analyst_id(self):
        return self._analyst_id

    @analyst_id.setter
    def analyst_id(self, value):
        self._analyst_id = check_id(value, "AnalystID")

    @property
    def first_name(self):
        return self._first_name

    @first_name.setter
    def first_name(self, value):
        self._first_name = check_text(value, "FirstName", 50)

    @property
    def last_name(self):
        return self._last_name

    @last_name.setter
    def last_name(self, value):
        self._last_name = check_text(value, "LastName", 50)

    @property
    def email(self):
        return self._email

    @email.setter
    def email(self, value):
        value = check_text(value, "Email", 100)
        if "@" not in value or "." not in value.split("@")[-1]:
            raise ValueError("Email must look like name@company.com")
        self._email = value

    def full_name(self):
        return f"{self._first_name} {self._last_name}"

    def __str__(self):
        return f"Analyst {self._analyst_id}: {self.full_name()} <{self._email}>"