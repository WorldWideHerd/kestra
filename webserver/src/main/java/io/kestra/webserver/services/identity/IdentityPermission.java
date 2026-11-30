package io.kestra.webserver.services.identity;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import io.micronaut.aop.Around;

@Around
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.METHOD)
public @interface IdentityPermission {
    Scope value() default Scope.RESOURCE;

    Action action() default Action.READ;

    String namespace() default "namespace";

    String body() default "request";

    enum Action { READ, WRITE }

    enum Scope { RESOURCE, QUERY, FLOW_SOURCE, FLOW_IDS, EXECUTION_IDS, TRIGGER_BODY, GLOBAL }
}
