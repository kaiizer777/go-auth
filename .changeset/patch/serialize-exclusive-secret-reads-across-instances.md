Exclusive TOTP secret reads inside a MongoDB transaction now fence on the secret document, so concurrent transactions from different instances serialize instead of both reading the same snapshot.
