package com.aman.securitydemo.exception;

public class OperationNotPermittedException extends RuntimeException {
    public OperationNotPermittedException(String msg ){
          super(msg);
    }
}
