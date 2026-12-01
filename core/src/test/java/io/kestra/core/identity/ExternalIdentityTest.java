package io.kestra.core.identity;

import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ExternalIdentityTest {
    @Test
    void shouldUseAnUnambiguousCaseSensitiveIssuerAndSubjectKeyIndependentOfLocalProviderAliases() {
        var original = new ExternalIdentity("https://idp.example/ab", "c", "company", "user", Instant.EPOCH);
        var alias = new ExternalIdentity(original.issuer(), original.subject(), "alias", "other-user", Instant.now());
        assertThat(original.id()).matches("[0-9a-f]{64}").isEqualTo(alias.id());
        assertThat(List.of(original.id(), ExternalIdentity.key("https://idp.example/a", "bc"), ExternalIdentity.key("https://IDP.example/ab", "c"), ExternalIdentity.key("https://idp.example/ab", "C"))).doesNotHaveDuplicates();
    }

    @Test
    void shouldNotRevealIdentifiersOrTemporaryProtocolSecretsInDiagnosticStrings() {
        var binding = new ExternalIdentity("https://private-idp.example", "PrivateSubject1", "private-provider", "private-user", Instant.EPOCH);
        assertThat(binding.toString()).contains(binding.id()).doesNotContain(binding.issuer(), binding.subject(), binding.providerId(), binding.userId());
        var flow = new OidcFlow("state-hash", "browser-hash", "private-provider", "PrivateNonce1", "PrivateVerifier1", Instant.EPOCH,
            OidcFlow.Mode.LINK, "private-user", "private-version", "private-session", "configuration", "/private-path");
        assertThat(flow.toString()).contains("state-hash", "LINK").doesNotContain("browser-hash", "private-provider", "PrivateNonce1", "PrivateVerifier1", "private-user", "private-version", "private-session", "/private-path");
    }

    @ParameterizedTest
    @MethodSource("invalidReferences")
    void shouldRejectAmbiguousAndUnboundedExternalIdentityReferences(String issuer, String subject) {
        assertThatThrownBy(() -> new ExternalIdentity(issuer, subject, "company", "member", Instant.EPOCH)).isInstanceOfAny(IllegalArgumentException.class, NullPointerException.class);
    }

    private static Stream<Arguments> invalidReferences() {
        return Stream.of(Arguments.of(null, "subject"), Arguments.of("https://idp.example", null), Arguments.of("", "subject"), Arguments.of(" ", "subject"),
            Arguments.of("https://idp.example", ""), Arguments.of("https://idp.example", " "), Arguments.of("https://idp.example\0suffix", "subject"),
            Arguments.of("https://idp.example", "sub\0ject"), Arguments.of("i".repeat(2049), "subject"), Arguments.of("https://idp.example", "s".repeat(256)));
    }
}
