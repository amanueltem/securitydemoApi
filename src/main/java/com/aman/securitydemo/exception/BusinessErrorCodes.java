package com.aman.securitydemo.exception;

import org.springframework.http.HttpStatus;
import lombok.Getter;

public enum BusinessErrorCodes {

    NO_CODE(0, HttpStatus.NOT_IMPLEMENTED, "No code"),
    ACCOUNT_LOCKED(302, HttpStatus.FORBIDDEN, "User account is locked."),
    ACCOUNT_DISABLED(303, HttpStatus.FORBIDDEN, "User account is disabled."),
    BAD_CREDENTIALS(304, HttpStatus.FORBIDDEN, "Login and/or password is incorrect"),
    JWT_EXPIRED(305,HttpStatus.NOT_ACCEPTABLE,"jwt expired.");

    @Getter
    private final int code;

    @Getter
    private final String description;

    @Getter
    private final HttpStatus httpStatus;

    BusinessErrorCodes(int code, HttpStatus httpStatus, String description) {
        this.code = code;
        this.httpStatus = httpStatus;
        this.description = description;
    }
}

