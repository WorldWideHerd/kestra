package io.kestra.core.events;

import io.kestra.core.serializers.JacksonMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.*;

class ActorCredentialTest {
    @ParameterizedTest @ValueSource(strings = {"{}", "{\"userId\":\"legacy\"}", "{\"userId\":\"legacy\",\"ipAddress\":\"127.0.0.1\",\"impersonatedBy\":null}"})
    void shouldReadPersistedLegacyActorsWithoutAServiceAccountCredential(String json) throws Exception {
        Actor actor = JacksonMapper.ofJson().readValue(json, Actor.class);
        assertThat(actor.credentialId()).isNull();
        assertThat(actor.userId()).isEqualTo(json.equals("{}") ? null : "legacy");
    }

    @Test void shouldRoundTripNonSecretCredentialAttributionAndPreserveItInPropagatedContext() throws Exception {
        var actor = new Actor("sa_ci", "127.0.0.1", null, "credential-id");
        String encoded = JacksonMapper.ofJson().writeValueAsString(actor);
        assertThat(JacksonMapper.ofJson().readValue(encoded, Actor.class)).isEqualTo(actor);
        try (var ignored = Actor.propagate(actor)) {
            assertThat(io.micronaut.core.propagation.PropagatedContext.getOrEmpty().find(Actor.class)).contains(actor);
        }
    }
}
