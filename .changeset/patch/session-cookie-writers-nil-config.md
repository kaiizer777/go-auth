Session cookie writers and reader now tolerate a nil or partial config by falling back to the default cookie name and a safe path instead of panicking or emitting unusable cookies.
