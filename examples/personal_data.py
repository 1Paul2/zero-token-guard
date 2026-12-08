"""Personal data in code: once committed, it is published with the repository.

Fix: use placeholders such as user@example.com in code and tests, and keep real records in
a database or a file that is never committed. Every value below is fake: the address does
not belong to anyone, and the DNI is the number usually shown as an example.
"""

TEST_CUSTOMER = {
    "name": "Fake Person",
    "email": "fake.person.0000@gmail.com",  # expected: ZTG-PII-001
    "dni": "12345678Z",  # expected: ZTG-PII-004
}
