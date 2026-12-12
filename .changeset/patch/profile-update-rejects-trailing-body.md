Profile updates now reject request bodies carrying trailing data or no body at all with a 400 invalid request body response, instead of ignoring trailing data or panicking on a nil body.
