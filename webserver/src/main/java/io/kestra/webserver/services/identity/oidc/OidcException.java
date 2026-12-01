package io.kestra.webserver.services.identity.oidc;

import java.io.Serial;

import io.kestra.core.exceptions.KestraRuntimeException;

public class OidcException extends KestraRuntimeException {
    @Serial
    private static final long serialVersionUID = 1L;
    private final Reason reason;

    public OidcException(Reason reason) {
        super("Single sign-on could not be completed.");
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }

    public enum Reason { INVALID_REQUEST, INVALID_STATE, PROVIDER_UNAVAILABLE, INVALID_METADATA, INVALID_TOKEN, NOT_LINKED, ACCOUNT_UNAVAILABLE, LINK_CONFLICT, RATE_LIMITED, CANCELLED }
}
