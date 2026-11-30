package io.kestra.webserver.services.identity;

import java.util.function.Supplier;

import io.kestra.core.events.Actor;
import io.kestra.webserver.services.ai.agent.AgentCallContext;
import io.kestra.webserver.services.ai.agent.tool.AgentToolCallScope;
import io.kestra.webserver.services.ai.agent.tool.DefaultAgentToolCallScope;

import io.micronaut.context.annotation.Replaces;
import io.micronaut.context.annotation.Requires;
import io.micronaut.core.propagation.PropagatedContext;
import jakarta.inject.Singleton;

@Singleton
@Replaces(DefaultAgentToolCallScope.class)
@Requires(beans = IdentityService.class)
public class IdentityAgentToolCallScope implements AgentToolCallScope {
    @Override
    public <T> T call(AgentCallContext.Context context, Supplier<T> toolCall) {
        String userId = context.principal() == null ? null : context.principal().userId();
        Actor actor = context.actor() == null ? new Actor(userId, null, null) : context.actor();
        try (var ignored = PropagatedContext.getOrEmpty().plus(new IdentityContext(userId)).plus(actor).propagate()) {
            return toolCall.get();
        }
    }
}
