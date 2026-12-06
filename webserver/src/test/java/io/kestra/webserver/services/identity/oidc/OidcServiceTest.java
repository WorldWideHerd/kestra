package io.kestra.webserver.services.identity.oidc;

import java.net.InetSocketAddress;
import java.net.URI;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;

import io.kestra.core.identity.ExternalIdentity;
import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.identity.OidcFlow;
import io.kestra.core.identity.OidcRepository;
import io.kestra.core.utils.Hashing;
import io.kestra.webserver.services.identity.IdentityService;

import io.micronaut.http.HttpParameters;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.cookie.Cookies;
import io.micronaut.http.exceptions.HttpStatusException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class OidcServiceTest {
    private static final Instant NOW = Instant.parse("2026-12-01T10:00:00Z");
    private final OidcRepository repository = mock(OidcRepository.class);
    private final IdentityRepository users = mock(IdentityRepository.class);
    private final IdentityService identity = mock(IdentityService.class);
    private final OidcProtocolClient protocol = mock(OidcProtocolClient.class);
    private final Map<String, String> cookies = new HashMap<>();
    private final Map<String, List<String>> query = new HashMap<>();
    private final HttpRequest<?> request = mock(HttpRequest.class);
    private OidcConfiguration configuration;
    private OidcService service;

    @BeforeEach
    void setUp() {
        configuration = configuration("https://kestra.example/prefix", "client", "https://idp.example", List.of("openid"), Duration.ofMinutes(5));
        service = service(configuration);
        when(identity.isInitialized()).thenReturn(true);
        when(request.getRemoteAddress()).thenReturn(new InetSocketAddress("127.0.0.1", 12345));
        var browserCookies = mock(Cookies.class);
        when(request.getCookies()).thenReturn(browserCookies);
        when(browserCookies.findCookie(anyString())).thenAnswer(invocation -> Optional.ofNullable(cookies.get(invocation.getArgument(0))).map(value -> Cookie.of(invocation.getArgument(0), value)));
        var parameters = mock(HttpParameters.class);
        when(request.getParameters()).thenReturn(parameters);
        when(parameters.getAll(anyString())).thenAnswer(invocation -> query.getOrDefault(invocation.getArgument(0), List.of()));
        when(protocol.authorize(eq("company"), anyString(), any())).thenAnswer(invocation -> URI.create("https://idp.example/authorize?state=" + invocation.getArgument(1)));
    }

    @Test
    void shouldPersistOnlyHashedBrowserAndStateIdentifiersWithIndependentSecretsAndAFixedExpiry() {
        var response = service.start(request, "company", "/main/flows?query=x#tab");
        var saved = ArgumentCaptor.forClass(OidcFlow.class);
        verify(repository).createFlow(saved.capture());
        var flow = saved.getValue();
        String browser = response.getCookies().findCookie("__Host-KESTRA_OIDC").orElseThrow().getValue();
        String state = URI.create(response.header("Location")).getQuery().substring("state=".length());
        assertThat(browser).matches("[A-Za-z0-9_-]{43}");
        assertThat(state).matches("[A-Za-z0-9_-]{43}");
        assertThat(flow.stateHash()).isEqualTo(Hashing.sha256Hex(state));
        assertThat(flow.browserHash()).isEqualTo(Hashing.sha256Hex(browser));
        assertThat(List.of(browser, state, flow.nonce(), flow.verifier())).doesNotHaveDuplicates();
        assertThat(flow.expiresAt()).isEqualTo(NOW.plusSeconds(300));
        assertThat(flow.returnPath()).isEqualTo("/main/flows?query=x#tab");
        assertThat(flow.mode()).isEqualTo(OidcFlow.Mode.LOGIN);
        assertThat(flow.userId()).isNull();
        assertThat(flow.toString()).doesNotContain(browser, state, flow.nonce(), flow.verifier(), "query=x");
    }

    @Test
    void shouldPreserveIndependentParallelBrowserFlowsAndReuseOnlyAValidBrowserBinding() {
        var first = begin();
        var second = begin();
        assertThat(first.stateHash()).isNotEqualTo(second.stateHash());
        assertThat(first.browserHash()).isEqualTo(second.browserHash());
        assertThat(first.nonce()).isNotEqualTo(second.nonce());
        assertThat(first.verifier()).isNotEqualTo(second.verifier());
    }

    @Test
    void shouldLimitStartRequestsPerPeerWithoutPersistingRejectedAttempts() {
        for (int i = 0; i < 4; i++) service.start(request, "company", "/");
        assertThatThrownBy(() -> service.start(request, "company", "/")).isInstanceOfSatisfying(HttpStatusException.class, failure -> assertThat(failure.getStatus().getCode()).isEqualTo(429));
        verify(repository, times(4)).createFlow(any());
        when(request.getRemoteAddress()).thenReturn(new InetSocketAddress("127.0.0.2", 12345));
        assertThat(service.start(request, "company", "/").code()).isEqualTo(303);
        verify(repository, times(5)).createFlow(any());
    }

    @Test
    void shouldRefuseSsoBeforeTheProtectedOwnerExists() {
        when(identity.isInitialized()).thenReturn(false);
        assertThatThrownBy(() -> service.start(request, "company", "/")).isInstanceOfSatisfying(HttpStatusException.class, failure -> assertThat(failure.getStatus().getCode()).isEqualTo(409));
        verify(repository, never()).createFlow(any());
        verify(protocol, never()).authorize(anyString(), anyString(), any());
    }

    @Test
    void shouldNeverRedirectToTheProviderWhenTheChallengeCannotBePersisted() {
        doThrow(new IllegalStateException("Database unavailable")).when(repository).createFlow(any());
        assertThatThrownBy(() -> service.start(request, "company", "/")).isInstanceOf(IllegalStateException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"issuer", "client", "base", "scopes", "ttl"})
    void shouldInvalidatePendingFlowsBeforeTokenExchangeWhenTheProviderConfigurationChanges(String change) {
        var flow = begin();
        prepareCallback(flow);
        var modified = configuration(change.equals("base") ? "https://kestra.example/other" : "https://kestra.example/prefix",
            change.equals("client") ? "other-client" : "client", change.equals("issuer") ? "https://other.example" : "https://idp.example",
            change.equals("scopes") ? List.of("openid", "profile") : List.of("openid"), change.equals("ttl") ? Duration.ofMinutes(4) : Duration.ofMinutes(5));
        var response = service(modified).callback(request, "company");
        assertThat(response.code()).isEqualTo(303);
        assertThat(response.header("Location")).isEqualTo(modified.uiUri("/login?sso=failed").toString());
        assertThat(response.getCookies().findCookie(IdentityService.SESSION_COOKIE)).isEmpty();
        verify(protocol, never()).exchange(anyString(), anyString(), any(), any());
        verify(identity, never()).signIn(any(), any(), any(), anyBoolean());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "short", "a a", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"})
    void shouldRejectMalformedBrowserBindingsBeforeLookingUpAChallenge(String value) {
        query.put("state", List.of("s".repeat(43)));
        cookies.put("__Host-KESTRA_OIDC", value);
        assertFailure(service.callback(request, "company"));
        verify(repository, never()).consumeFlow(anyString(), anyString(), anyString(), any());
    }

    @ParameterizedTest
    @ValueSource(strings = {"disabled", "owner", "deleted", "unbound"})
    void shouldNotIssueASessionForAnUnavailableOrUnboundLocalAccount(String reason) {
        var flow = begin();
        prepareCallback(flow);
        when(protocol.exchange(eq("company"), eq("authorization-code"), any(), eq(flow))).thenReturn(new OidcTokenValidator.Principal("https://idp.example", "subject"));
        var user = new LocalUser("member", "member@example.com", "Member", "salt", "hash", "version", reason.equals("owner"), reason.equals("disabled"), NOW);
        when(repository.findUserByIdentity("https://idp.example", "subject")).thenReturn(reason.equals("unbound") || reason.equals("deleted") ? Optional.empty() : Optional.of(user));
        assertFailure(service.callback(request, "company"));
        verify(identity, never()).signIn(any(), any(), any(), anyBoolean());
    }

    @ParameterizedTest
    @ValueSource(strings = {"code-duplicate", "code-blank", "code-long", "iss-duplicate", "iss-long", "error-duplicate", "error-long"})
    void shouldConsumeAValidChallengeButRefuseMalformedCallbackParametersBeforeTokenExchange(String attack) {
        var flow = begin();
        prepareCallback(flow);
        String parameter = attack.split("-")[0];
        query.put(parameter, attack.endsWith("duplicate") ? List.of("one", "two") : List.of(attack.endsWith("blank") ? "" : "x".repeat(parameter.equals("code") ? 8193 : parameter.equals("iss") ? 2049 : 257)));
        assertFailure(service.callback(request, "company"));
        verify(repository).consumeFlow(flow.stateHash(), flow.browserHash(), "company", NOW);
        verify(protocol, never()).exchange(anyString(), anyString(), any(), any());
    }

    @Test
    void shouldRedactUnexpectedCallbackFailuresAndKeepTheConfiguredLocalReturnOrigin() {
        var flow = begin();
        prepareCallback(flow);
        when(protocol.exchange(eq("company"), eq("authorization-code"), any(), eq(flow))).thenThrow(new IllegalStateException("SensitiveProviderToken1"));
        var response = service.callback(request, "company");
        assertFailure(response);
        assertThat(response.toString()).doesNotContain("SensitiveProviderToken1");
    }

    @Test
    void shouldKeepPasswordProofAndRedirectSecretsOutOfRequestDiagnostics() {
        assertThat(new io.kestra.webserver.controllers.api.OidcController.Link("PrivatePassword1", "/private-path").toString()).doesNotContain("PrivatePassword1", "/private-path");
        assertThat(new io.kestra.webserver.controllers.api.OidcController.Unlink("PrivatePassword1").toString()).doesNotContain("PrivatePassword1");
        assertThat(new OidcService.Start("https://idp.example?state=PrivateState1").toString()).doesNotContain("PrivateState1", "idp.example");
    }

    @Test
    void shouldNotRefreshTheCredentialVersionAfterResolvingAnIdentity() {
        var flow = begin();
        prepareCallback(flow);
        var snapshot = new LocalUser("member", "member@example.com", "Member", "salt", "hash", "before-unlink", false, false, NOW);
        var afterUnlink = new LocalUser(snapshot.id(), snapshot.email(), snapshot.name(), "salt", "hash", "after-unlink", false, false, NOW);
        when(protocol.exchange(eq("company"), eq("authorization-code"), any(), eq(flow))).thenReturn(new OidcTokenValidator.Principal("https://idp.example", "subject"));
        when(repository.findIdentity("https://idp.example", "subject")).thenReturn(Optional.of(new ExternalIdentity("https://idp.example", "subject", "company", snapshot.id(), NOW)));
        when(users.findById(snapshot.id())).thenReturn(Optional.of(afterUnlink));
        when(repository.findUserByIdentity("https://idp.example", "subject")).thenReturn(Optional.of(snapshot));

        var response = service.callback(request, "company");

        assertThat(response.header("Location")).isEqualTo(configuration.uiUri(flow.returnPath()).toString());
        verify(identity).signIn(eq(request), eq(snapshot), any(), eq(true));
        verify(users, never()).findById(anyString());
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void shouldCheckTheOriginalSessionAtThePostExchangeTimeBeforeCompletingALink(boolean sessionSurvives) {
        var now = new AtomicReference<>(NOW);
        Clock clock = mock(Clock.class);
        when(clock.instant()).thenAnswer(_ -> now.get());
        service = new OidcService(configuration, repository, users, identity, protocol, Optional.empty(), clock);
        var initial = begin();
        var caller = new LocalUser("member", "member@example.com", "Member", "salt", "hash", "v", false, false, NOW);
        var linked = new LocalUser(caller.id(), caller.email(), caller.name(), "salt", "hash", "linked-v", false, false, NOW);
        var flow = new OidcFlow(initial.stateHash(), initial.browserHash(), initial.providerId(), initial.nonce(), initial.verifier(), initial.expiresAt(),
            OidcFlow.Mode.LINK, caller.id(), caller.authVersion(), "initiating-session", initial.configurationHash(), initial.returnPath());
        prepareCallback(flow);
        when(users.findSessionUser("initiating-session", NOW)).thenReturn(Optional.of(caller));
        when(protocol.exchange(eq("company"), eq("authorization-code"), any(), eq(flow))).thenAnswer(_ -> {
            now.set(NOW.plusSeconds(5));
            return new OidcTokenValidator.Principal("https://idp.example", "subject");
        });
        when(repository.link(any(), eq(caller.authVersion()), eq("initiating-session"), eq(NOW.plusSeconds(5))))
            .thenReturn(sessionSurvives ? Optional.of(linked) : Optional.empty());

        var response = service.callback(request, "company");

        verify(repository).link(any(), eq(caller.authVersion()), eq("initiating-session"), eq(NOW.plusSeconds(5)));
        if (sessionSurvives) {
            assertThat(response.header("Location")).endsWith("/ui/main/flows?sso=linked");
            verify(identity).signIn(eq(request), eq(linked), any(), eq(true));
        } else {
            assertThat(response.header("Location")).endsWith("/ui/main/flows?sso=failed");
            verify(identity, never()).signIn(any(), any(), any(), anyBoolean());
        }
    }

    private OidcFlow begin() {
        var response = service.start(request, "company", "/main/flows");
        cookies.put("__Host-KESTRA_OIDC", response.getCookies().findCookie("__Host-KESTRA_OIDC").orElseThrow().getValue());
        query.put("state", List.of(URI.create(response.header("Location")).getQuery().substring("state=".length())));
        var saved = ArgumentCaptor.forClass(OidcFlow.class);
        verify(repository, org.mockito.Mockito.atLeastOnce()).createFlow(saved.capture());
        return saved.getValue();
    }

    private void prepareCallback(OidcFlow flow) {
        query.put("code", List.of("authorization-code"));
        when(repository.consumeFlow(eq(flow.stateHash()), eq(flow.browserHash()), eq("company"), eq(NOW))).thenReturn(Optional.of(flow));
    }

    private static void assertFailure(io.micronaut.http.HttpResponse<?> response) {
        assertThat(response.code()).isEqualTo(303);
        assertThat(response.header("Location")).isEqualTo("https://kestra.example/prefix/ui/login?sso=failed");
        assertThat(response.header("Cache-Control")).isEqualTo("no-store");
        assertThat(response.getCookies().findCookie(IdentityService.SESSION_COOKIE)).isEmpty();
    }

    private OidcService service(OidcConfiguration config) {
        return new OidcService(config, repository, users, identity, protocol, Optional.empty(), Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private static OidcConfiguration configuration(String base, String client, String issuer, List<String> scopes, Duration ttl) {
        return new OidcConfiguration(URI.create(base), false, ttl, Duration.ofSeconds(5), 4, Map.of("company", new OidcConfiguration.Provider("Company", URI.create(issuer), client, null, null, scopes)));
    }
}
