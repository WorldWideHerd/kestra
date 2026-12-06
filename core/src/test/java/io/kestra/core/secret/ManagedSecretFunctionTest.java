package io.kestra.core.secret;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

import io.kestra.core.runners.RunVariables;
import io.kestra.core.runners.pebble.functions.SecretFunction;
import io.kestra.core.services.NamespaceService;
import io.pebbletemplates.pebble.error.PebbleException;
import io.pebbletemplates.pebble.template.EvaluationContext;
import io.pebbletemplates.pebble.template.PebbleTemplate;
import jakarta.inject.Provider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;

class ManagedSecretFunctionTest {
    private final ManagedSecretResolver resolver = mock(ManagedSecretResolver.class);
    private final SecretService service = new SecretService(Optional.of(resolver), Optional.of(new ManagedSecretConfiguration(true)));
    private final SecretFunction function = new SecretFunction();
    private final EvaluationContext context = mock(EvaluationContext.class);
    private final PebbleTemplate template = mock(PebbleTemplate.class);
    private final List<String> masked = new ArrayList<>();

    @BeforeEach void setup() throws Exception {
        inject("secretService", (Provider<SecretService>) () -> service);
        inject("namespaceService", (Provider<NamespaceService>) () -> mock(NamespaceService.class));
        var decoded = SecretService.class.getDeclaredField("decodedSecrets");
        decoded.setAccessible(true);
        decoded.set(service, Map.of());
        when(context.getVariable("flow")).thenReturn(Map.of("tenantId", "main", "namespace", "company.team"));
        when(context.getVariable(RunVariables.SECRET_CONSUMER_VARIABLE_NAME)).thenReturn((Consumer<String>) masked::add);
        when(template.getName()).thenReturn("test");
    }

    @ParameterizedTest @ValueSource(strings = {"value", "full", "subkey"})
    void shouldResolveManagedSecretsAndRegisterTheReturnedValueForLogMasking(String mode) {
        String value = mode.equals("subkey") ? "{\"password\":\"private\"}" : "private";
        when(resolver.find("main", "company.team", "TOKEN")).thenReturn(Optional.of(value));
        var args = new HashMap<String, Object>(Map.of("key", "TOKEN"));
        if (mode.equals("full")) args.put("full", true);
        if (mode.equals("subkey")) args.put("subkey", "password");
        Object result = function.execute(args, template, context, 1);
        assertThat(result).isEqualTo(mode.equals("full") ? Map.of("value", "private") : "private");
        assertThat(masked).containsExactly("private");
    }

    @ParameterizedTest @ValueSource(booleans = {true, false})
    void shouldSuppressOnlyMissingSecretsAndNeverSuppressProviderFailures(boolean full) {
        var args = Map.<String, Object>of("key", "TOKEN", "errorOnMissing", false, "full", full);
        assertThat(function.execute(args, template, context, 1)).isNull();
        when(resolver.find("main", "company.team", "TOKEN")).thenThrow(new SecretException("Managed secrets are unavailable."));
        assertThatThrownBy(() -> function.execute(args, template, context, 1)).isInstanceOf(PebbleException.class).hasMessageContaining("Managed secrets are unavailable.");
        assertThat(masked).isEmpty();
    }

    @ParameterizedTest @ValueSource(strings = {"company.other", "company.team.child", "unrelated"})
    void shouldRejectExplicitNamespaceBypassesEvenWithErrorOnMissingDisabled(String namespace) {
        assertThatThrownBy(() -> function.execute(Map.of("key", "TOKEN", "namespace", namespace, "errorOnMissing", false), template, context, 1))
            .isInstanceOf(SecretException.class);
        verifyNoInteractions(resolver);
    }

    @Test
    void shouldAllowAnExplicitParentOnlyThroughTheSameTenant() {
        when(resolver.find("main", "company", "TOKEN")).thenReturn(Optional.of("private"));
        assertThat(function.execute(Map.of("key", "TOKEN", "namespace", "company"), template, context, 1)).isEqualTo("private");
        verify(resolver).find("main", "company", "TOKEN");
    }

    @ParameterizedTest @ValueSource(strings = {"company._internal", "company.-ops", "company._", "company.-", "company._internal.-ops"})
    void shouldRenderAndMaskSecretsInEverySupportedNamespaceSegment(String namespace) {
        when(context.getVariable("flow")).thenReturn(Map.of("tenantId", "main", "namespace", namespace + ".child"));
        when(resolver.find("main", namespace, "TOKEN")).thenReturn(Optional.of("private"));
        assertThat(function.execute(Map.of("key", "TOKEN", "namespace", namespace), template, context, 1)).isEqualTo("private");
        assertThat(masked).containsExactly("private");
        verify(resolver).find("main", namespace, "TOKEN");
    }

    private void inject(String fieldName, Object value) throws Exception {
        var field = SecretFunction.class.getDeclaredField(fieldName);
        field.setAccessible(true);
        field.set(function, value);
    }
}
