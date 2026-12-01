package io.kestra.webserver.services.identity.oidc;

import java.net.URI;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;

import io.kestra.core.audit.AuditEvent;
import io.kestra.core.audit.AuditService;
import io.kestra.core.events.Actor;
import io.kestra.core.identity.ExternalIdentity;
import io.kestra.core.identity.IdentityRepository;
import io.kestra.core.identity.LocalUser;
import io.kestra.core.identity.OidcFlow;
import io.kestra.core.identity.OidcRepository;
import io.kestra.core.repositories.ArrayListTotal;
import io.kestra.core.utils.Hashing;
import io.kestra.webserver.services.identity.IdentityService;

import io.micronaut.context.annotation.Requires;
import io.micronaut.http.HttpRequest;
import io.micronaut.http.HttpResponse;
import io.micronaut.http.HttpStatus;
import io.micronaut.http.MutableHttpResponse;
import io.micronaut.http.cookie.Cookie;
import io.micronaut.http.cookie.SameSite;
import io.micronaut.http.exceptions.HttpStatusException;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Singleton
@Requires(beans = IdentityService.class)
@Requires(property = "kestra.server.identity.oidc.enabled", value = "true")
public class OidcService {
    private static final Logger LOG = LoggerFactory.getLogger(OidcService.class);
    private static final SecureRandom RANDOM = new SecureRandom();
    private final OidcConfiguration configuration;
    private final OidcRepository repository;
    private final IdentityRepository users;
    private final IdentityService identity;
    private final OidcProtocolClient protocol;
    private final Optional<AuditService> audit;
    private final Clock clock;
    private final Cache<String, AtomicInteger> starts = Caffeine.newBuilder().maximumSize(10_000).expireAfterWrite(Duration.ofMinutes(1)).build();

    @Inject
    public OidcService(OidcConfiguration configuration, OidcRepository repository, IdentityRepository users,
        IdentityService identity, OidcProtocolClient protocol, Optional<AuditService> audit) {
        this(configuration, repository, users, identity, protocol, audit, Clock.systemUTC());
    }

    OidcService(OidcConfiguration configuration, OidcRepository repository, IdentityRepository users,
        IdentityService identity, OidcProtocolClient protocol, Optional<AuditService> audit, Clock clock) {
        this.configuration = configuration;
        this.repository = repository;
        this.users = users;
        this.identity = identity;
        this.protocol = protocol;
        this.audit = audit;
        this.clock = clock;
    }

    public List<Provider> providers() {
        return configuration.providers().entrySet().stream().sorted(java.util.Map.Entry.comparingByKey())
            .map(entry -> new Provider(entry.getKey(), entry.getValue().label())).toList();
    }

    public ArrayListTotal<ExternalIdentity> listIdentities(HttpRequest<?> request, int page, int size) {
        return repository.findByUser(identity.requireUser(request).id(), page, size);
    }

    public MutableHttpResponse<?> start(HttpRequest<?> request, String providerId, String returnPath) {
        try {
            var start = begin(request, providerId, returnPath, null, null);
            return headers(HttpResponse.seeOther(start.redirectUri()).cookie(start.cookie()));
        } catch (OidcException failure) {
            authentication(request, null, AuditEvent.Outcome.FAILURE, "OidcService.start." + failure.reason().name());
            return headers(HttpResponse.seeOther(configuration.uiUri("/login?sso=failed")));
        }
    }

    public MutableHttpResponse<Start> link(HttpRequest<?> request, String providerId, String password, String returnPath) {
        var user = reauthenticate(request, password);
        String session = identity.currentSessionHash(request).orElseThrow(() -> new HttpStatusException(HttpStatus.FORBIDDEN, "Sign in with a session before linking an identity."));
        try {
            var start = begin(request, providerId, returnPath, user, session);
            return headers(HttpResponse.ok(new Start(start.redirectUri().toString())).cookie(start.cookie()));
        } catch (OidcException failure) {
            throw new HttpStatusException(HttpStatus.SERVICE_UNAVAILABLE, "Single sign-on could not be started.");
        }
    }

    public MutableHttpResponse<LocalUser> unlink(HttpRequest<?> request, String identityId, String password) {
        LocalUser before = reauthenticate(request, password);
        LocalUser after = repository.unlink(before.id(), identityId, before.authVersion())
            .orElseThrow(() -> new HttpStatusException(HttpStatus.CONFLICT, "The identity could not be removed. Reload the account before trying again."));
        account(request, AuditEvent.Action.IDENTITY_UNLINK, before, after, "OidcService.unlink");
        return signIn(request, after, HttpResponse.ok(after));
    }

    public MutableHttpResponse<?> callback(HttpRequest<?> request, String providerId) {
        OidcFlow flow = null;
        LocalUser caller = null;
        try {
            provider(providerId);
            String state = single(request, "state", true, 43);
            if (!opaque(state)) throw new OidcException(OidcException.Reason.INVALID_STATE);
            String browser = browser(request).orElseThrow(() -> new OidcException(OidcException.Reason.INVALID_STATE));
            flow = repository.consumeFlow(Hashing.sha256Hex(state), Hashing.sha256Hex(browser), providerId, clock.instant())
                .orElseThrow(() -> new OidcException(OidcException.Reason.INVALID_STATE));
            if (!fingerprint(providerId).equals(flow.configurationHash())) throw new OidcException(OidcException.Reason.INVALID_STATE);
            if (OidcFlow.Mode.LINK == flow.mode()) {
                final OidcFlow pending = flow;
                caller = users.findSessionUser(flow.sessionHash(), clock.instant())
                    .filter(user -> user.id().equals(pending.userId()) && user.authVersion().equals(pending.authVersion()) && !user.owner() && !user.disabled())
                    .orElseThrow(() -> new OidcException(OidcException.Reason.ACCOUNT_UNAVAILABLE));
            }
            String code = single(request, "code", false, 8192);
            String error = single(request, "error", false, 256);
            String responseIssuer = single(request, "iss", false, 2048);
            if (error != null && code == null) throw new OidcException(OidcException.Reason.CANCELLED);
            if (code == null || error != null) throw new OidcException(OidcException.Reason.INVALID_REQUEST);
            var principal = protocol.exchange(providerId, code, responseIssuer, flow);
            LocalUser user;
            if (OidcFlow.Mode.LINK == flow.mode()) {
                var binding = new ExternalIdentity(principal.issuer(), principal.subject(), providerId, caller.id(), clock.instant());
                user = repository.link(binding, caller.authVersion()).orElseThrow(() -> new OidcException(OidcException.Reason.LINK_CONFLICT));
                account(request, AuditEvent.Action.IDENTITY_LINK, caller, user, "OidcService.link." + providerId);
            } else {
                var binding = repository.findIdentity(principal.issuer(), principal.subject()).orElseThrow(() -> new OidcException(OidcException.Reason.NOT_LINKED));
                user = users.findById(binding.userId()).filter(value -> !value.disabled() && !value.owner())
                    .orElseThrow(() -> new OidcException(OidcException.Reason.ACCOUNT_UNAVAILABLE));
            }
            String target = OidcFlow.Mode.LINK == flow.mode() ? withStatus(flow.returnPath(), "linked") : flow.returnPath();
            var response = signIn(request, user, HttpResponse.seeOther(configuration.uiUri(target)));
            authentication(request, user, AuditEvent.Outcome.SUCCESS, "OidcService.login." + providerId);
            return response;
        } catch (RuntimeException failure) {
            var reason = failure instanceof OidcException oidc ? oidc.reason() : OidcException.Reason.PROVIDER_UNAVAILABLE;
            if (!(failure instanceof OidcException)) LOG.error("OIDC callback could not complete ({}).", failure.getClass().getName());
            var outcome = OidcException.Reason.PROVIDER_UNAVAILABLE == reason || OidcException.Reason.INVALID_METADATA == reason || OidcException.Reason.CANCELLED == reason
                ? AuditEvent.Outcome.FAILURE : AuditEvent.Outcome.DENIED;
            authentication(request, caller, outcome, "OidcService.callback." + reason.name());
            String target = flow != null && OidcFlow.Mode.LINK == flow.mode() ? withStatus(flow.returnPath(), "failed") : "/login?sso=failed";
            return headers(HttpResponse.seeOther(configuration.uiUri(target)));
        }
    }

    private Begin begin(HttpRequest<?> request, String id, String path, LocalUser user, String session) {
        provider(id);
        if (!identity.isInitialized()) throw new HttpStatusException(HttpStatus.CONFLICT, "Initialize the local owner before using single sign-on.");
        String target;
        try {
            target = OidcConfiguration.returnPath(path);
        } catch (IllegalArgumentException failure) {
            throw new HttpStatusException(HttpStatus.BAD_REQUEST, "The sign-in return path must be a local application path.");
        }
        String ip = request.getRemoteAddress().getAddress().getHostAddress();
        int limit = configuration.maxStartsPerMinute();
        if (starts.get(ip, _ -> new AtomicInteger()).updateAndGet(value -> Math.min(value + 1, limit + 1)) > limit) throw new HttpStatusException(HttpStatus.TOO_MANY_REQUESTS, "Too many single sign-on attempts. Try again in one minute.");
        String state = opaque();
        String browser = browser(request).orElseGet(OidcService::opaque);
        var flow = new OidcFlow(Hashing.sha256Hex(state), Hashing.sha256Hex(browser), id, opaque(), opaque(), clock.instant().plus(configuration.flowTtl()),
            user == null ? OidcFlow.Mode.LOGIN : OidcFlow.Mode.LINK, user == null ? null : user.id(), user == null ? null : user.authVersion(), session, fingerprint(id), target);
        URI redirect = protocol.authorize(id, state, flow);
        repository.deleteExpiredFlows(clock.instant());
        repository.createFlow(flow);
        return new Begin(redirect, Cookie.of(cookieName(), browser).httpOnly(true).secure(configuration.secure()).sameSite(SameSite.Lax).path("/").maxAge(configuration.flowTtl().toSeconds()));
    }

    private LocalUser reauthenticate(HttpRequest<?> request, String password) {
        LocalUser user = identity.requireUser(request);
        if (user.owner()) throw new HttpStatusException(HttpStatus.FORBIDDEN, "The protected owner uses local password authentication.");
        return identity.login(request, user.email(), password).filter(value -> value.id().equals(user.id()) && value.authVersion().equals(user.authVersion()))
            .orElseThrow(() -> new HttpStatusException(HttpStatus.FORBIDDEN, "The current password is incorrect or the account changed."));
    }

    private <T> MutableHttpResponse<T> signIn(HttpRequest<?> request, LocalUser user, MutableHttpResponse<T> response) {
        identity.signIn(request, user, response, configuration.secure());
        return headers(response);
    }

    private void authentication(HttpRequest<?> request, LocalUser user, AuditEvent.Outcome outcome, String operation) {
        audit.ifPresent(service -> service.record(AuditEvent.Category.AUTHENTICATION, AuditEvent.Action.LOGIN, AuditEvent.Resource.ACCOUNT, "main", null,
            user == null ? null : user.id(), new Actor(user == null ? null : user.id(), request.getRemoteAddress().getAddress().getHostAddress(), null), outcome, null, operation, AuditService.requestId(), null));
    }

    private void account(HttpRequest<?> request, AuditEvent.Action action, LocalUser before, LocalUser after, String operation) {
        try (var ignored = Actor.propagate(identity.actor(request, after))) {
            audit.ifPresent(service -> service.account(action, after, before, after, false, operation));
        }
    }

    private Optional<String> browser(HttpRequest<?> request) {
        return request.getCookies().findCookie(cookieName()).map(Cookie::getValue).filter(OidcService::opaque);
    }

    private String cookieName() {
        return configuration.secure() ? "__Host-KESTRA_OIDC" : "KESTRA_OIDC";
    }

    private void provider(String id) {
        if (!configuration.providers().containsKey(id)) throw new OidcException(OidcException.Reason.INVALID_REQUEST);
    }

    private String fingerprint(String id) {
        var provider = configuration.providers().get(id);
        return Hashing.sha256Hex(provider.issuer() + "\0" + provider.clientId() + "\0" + configuration.callbackUri(id) + "\0" +
            provider.clientAuthentication() + "\0" + String.join(" ", provider.scopes()) + "\0" + configuration.flowTtl());
    }

    private static String single(HttpRequest<?> request, String name, boolean required, int maxLength) {
        var values = request.getParameters().getAll(name);
        if (values.isEmpty() && !required) return null;
        if (values.size() != 1 || values.getFirst().isBlank() || values.getFirst().length() > maxLength) throw new OidcException(OidcException.Reason.INVALID_REQUEST);
        return values.getFirst();
    }

    private static String opaque() {
        byte[] bytes = new byte[32];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static boolean opaque(String value) {
        return value != null && value.matches("[A-Za-z0-9_-]{43}");
    }

    private static String withStatus(String path, String status) {
        int fragment = path.indexOf('#');
        String base = fragment < 0 ? path : path.substring(0, fragment);
        return base + (base.contains("?") ? "&" : "?") + "sso=" + status + (fragment < 0 ? "" : path.substring(fragment));
    }

    private static <T> MutableHttpResponse<T> headers(MutableHttpResponse<T> response) {
        return response.header("Cache-Control", "no-store").header("Pragma", "no-cache").header("Referrer-Policy", "no-referrer");
    }

    public record Provider(String id, String label) {
    }

    public record Start(String redirectUrl) {
        @Override
        public String toString() {
            return "OidcStart[redacted]";
        }
    }

    private record Begin(URI redirectUri, Cookie cookie) {
    }
}
