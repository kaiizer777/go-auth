Passing a nil error to autherr.WriteJSON and calling HTTPStatus() on a nil *autherr.Error now produce a 500 internal-error response instead of 200 with an empty body.
