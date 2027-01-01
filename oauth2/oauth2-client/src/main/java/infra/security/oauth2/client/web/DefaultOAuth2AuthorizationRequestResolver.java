/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.oauth2.client.web;

import org.jspecify.annotations.Nullable;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;

import infra.http.uri.UriComponents;
import infra.http.uri.UriComponentsBuilder;
import infra.security.crypto.keygen.Base64StringKeyGenerator;
import infra.security.crypto.keygen.StringKeyGenerator;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.oidc.OidcScopes;
import infra.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import infra.security.web.util.matcher.PathPatternRequestMatcher;
import infra.security.web.util.UrlUtils;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.Assert;
import infra.util.CollectionUtils;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;

/**
 * An implementation of an {@link OAuth2AuthorizationRequestResolver} that attempts to
 * resolve an {@link OAuth2AuthorizationRequest} from the provided
 * {@code ServerHttpExchange} using the default request {@code URI} pattern
 * {@code /oauth2/authorization/{registrationId}}.
 *
 * <p>
 * <b>NOTE:</b> The default base {@code URI} {@code /oauth2/authorization} may be
 * overridden via its constructor
 * {@link #DefaultOAuth2AuthorizationRequestResolver(ClientRegistrationRepository, String)}.
 *
 * @author Joe Grandja
 * @author Rob Winch
 * @author Eddú Meléndez
 * @author Mark Heckler
 * @see OAuth2AuthorizationRequestResolver
 * @see OAuth2AuthorizationRequestRedirectFilter
 */
public final class DefaultOAuth2AuthorizationRequestResolver implements OAuth2AuthorizationRequestResolver {

  /**
   * The default base {@code URI} used for authorization requests.
   */
  public static final String DEFAULT_AUTHORIZATION_REQUEST_BASE_URI = "/oauth2/authorization";

  private static final String REGISTRATION_ID_URI_VARIABLE_NAME = "registrationId";

  private static final char PATH_DELIMITER = '/';

  private static final StringKeyGenerator DEFAULT_STATE_GENERATOR = new Base64StringKeyGenerator(
          Base64.getUrlEncoder());

  private static final StringKeyGenerator DEFAULT_SECURE_KEY_GENERATOR = new Base64StringKeyGenerator(
          Base64.getUrlEncoder().withoutPadding(), 96);

  private static final Consumer<OAuth2AuthorizationRequest.Builder> DEFAULT_PKCE_APPLIER = OAuth2AuthorizationRequestCustomizers
          .withPkce();

  private final ClientRegistrationRepository clientRegistrationRepository;

  private final RequestMatcher authorizationRequestMatcher;

  private Consumer<OAuth2AuthorizationRequest.Builder> authorizationRequestCustomizer = (customizer) -> {
  };

  /**
   * Constructs a {@code DefaultOAuth2AuthorizationRequestResolver} using the provided
   * parameters.
   *
   * @param clientRegistrationRepository the repository of client registrations
   * authorization requests
   */
  public DefaultOAuth2AuthorizationRequestResolver(ClientRegistrationRepository clientRegistrationRepository) {
    this(clientRegistrationRepository, DEFAULT_AUTHORIZATION_REQUEST_BASE_URI);
  }

  /**
   * Constructs a {@code DefaultOAuth2AuthorizationRequestResolver} using the provided
   * parameters.
   *
   * @param clientRegistrationRepository the repository of client registrations
   * @param authorizationRequestBaseUri the base {@code URI} used for resolving
   * authorization requests
   */
  public DefaultOAuth2AuthorizationRequestResolver(ClientRegistrationRepository clientRegistrationRepository,
          String authorizationRequestBaseUri) {
    Assert.notNull(clientRegistrationRepository, "clientRegistrationRepository is required");
    Assert.hasText(authorizationRequestBaseUri, "authorizationRequestBaseUri cannot be empty");
    this.clientRegistrationRepository = clientRegistrationRepository;
    this.authorizationRequestMatcher = PathPatternRequestMatcher.withDefaults()
            .matcher(authorizationRequestBaseUri + "/{" + REGISTRATION_ID_URI_VARIABLE_NAME + "}").withinApplication();
  }

  @Override
  public @Nullable OAuth2AuthorizationRequest resolve(ServerHttpExchange request) {
    String registrationId = resolveRegistrationId(request);
    if (registrationId == null) {
      return null;
    }
    String redirectUriAction = getAction(request, "login");
    return resolve(request, registrationId, redirectUriAction);
  }

  @Override
  public @Nullable OAuth2AuthorizationRequest resolve(ServerHttpExchange request, String registrationId) {
    if (registrationId == null) {
      return null;
    }
    String redirectUriAction = getAction(request, "authorize");
    return resolve(request, registrationId, redirectUriAction);
  }

  /**
   * Sets the {@code Consumer} to be provided the
   * {@link OAuth2AuthorizationRequest.Builder} allowing for further customizations.
   *
   * @param authorizationRequestCustomizer the {@code Consumer} to be provided the
   * {@link OAuth2AuthorizationRequest.Builder}
   * @see OAuth2AuthorizationRequestCustomizers
   */
  public void setAuthorizationRequestCustomizer(
          Consumer<OAuth2AuthorizationRequest.Builder> authorizationRequestCustomizer) {
    Assert.notNull(authorizationRequestCustomizer, "authorizationRequestCustomizer is required");
    this.authorizationRequestCustomizer = authorizationRequestCustomizer;
  }

  private String getAction(ServerHttpExchange request, String defaultAction) {
    String action = request.getParameter("action");
    if (action == null) {
      return defaultAction;
    }
    return action;
  }

  private @Nullable OAuth2AuthorizationRequest resolve(ServerHttpExchange request, @Nullable String registrationId, String redirectUriAction) {
    if (registrationId == null) {
      return null;
    }
    ClientRegistration clientRegistration = this.clientRegistrationRepository.findByRegistrationId(registrationId);
    if (clientRegistration == null) {
      throw new InvalidClientRegistrationIdException("Invalid Client Registration with Id: " + registrationId);
    }
    OAuth2AuthorizationRequest.Builder builder = getBuilder(clientRegistration);

    String redirectUriStr = expandRedirectUri(request, clientRegistration, redirectUriAction);

    String authorizationUri = clientRegistration.getProviderDetails().getAuthorizationUri();
    Assert.hasText(authorizationUri, "Authorization URI is required");
    // @formatter:off
		builder.clientId(clientRegistration.getClientId())
				.authorizationUri(authorizationUri)
				.redirectUri(redirectUriStr)
				.scopes(clientRegistration.getScopes())
				.state(DEFAULT_STATE_GENERATOR.generateKey());
		// @formatter:on

    this.authorizationRequestCustomizer.accept(builder);

    return builder.build();
  }

  private OAuth2AuthorizationRequest.Builder getBuilder(ClientRegistration clientRegistration) {
    if (AuthorizationGrantType.AUTHORIZATION_CODE.equals(clientRegistration.getAuthorizationGrantType())) {
      // @formatter:off
			OAuth2AuthorizationRequest.Builder builder = OAuth2AuthorizationRequest.authorizationCode()
					.attributes((attrs) ->
							attrs.put(OAuth2ParameterNames.REGISTRATION_ID, clientRegistration.getRegistrationId()));
			// @formatter:on
      if (CollectionUtils.isNotEmpty(clientRegistration.getScopes())
              && clientRegistration.getScopes().contains(OidcScopes.OPENID)) {
        // Section 3.1.2.1 Authentication Request -
        // https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest scope
        // REQUIRED. OpenID Connect requests MUST contain the "openid" scope
        // value.
        applyNonce(builder);
      }
      if (ClientAuthenticationMethod.NONE.equals(clientRegistration.getClientAuthenticationMethod())
              || clientRegistration.getClientSettings().isRequireProofKey()) {
        DEFAULT_PKCE_APPLIER.accept(builder);
      }
      return builder;
    }
    throw new IllegalArgumentException(
            "Invalid Authorization Grant Type (" + clientRegistration.getAuthorizationGrantType().getValue()
                    + ") for Client Registration with Id: " + clientRegistration.getRegistrationId());
  }

  private @Nullable String resolveRegistrationId(ServerHttpExchange request) {
    if (this.authorizationRequestMatcher.matches(request)) {
      return this.authorizationRequestMatcher.matcher(request)
              .getVariables()
              .get(REGISTRATION_ID_URI_VARIABLE_NAME);
    }
    return null;
  }

  /**
   * Expands the {@link ClientRegistration#getRedirectUri()} with following provided
   * variables:<br/>
   * - baseUrl (e.g. https://localhost/app) <br/>
   * - baseScheme (e.g. https) <br/>
   * - baseHost (e.g. localhost) <br/>
   * - basePort (e.g. :8080) <br/>
   * - basePath (e.g. /app) <br/>
   * - registrationId (e.g. google) <br/>
   * - action (e.g. login) <br/>
   * <p/>
   * Null variables are provided as empty strings.
   * <p/>
   * Default redirectUri is:
   * {@code infra.security.config.oauth2.client.CommonOAuth2Provider#DEFAULT_REDIRECT_URL}
   *
   * @return expanded URI
   */
  private static String expandRedirectUri(ServerHttpExchange request, ClientRegistration clientRegistration,
          String action) {
    Map<String, String> uriVariables = new HashMap<>();
    uriVariables.put("registrationId", clientRegistration.getRegistrationId());
    UriComponents uriComponents = UriComponentsBuilder.forURIString(UrlUtils.buildFullRequestUrl(request))
            .replacePath(request.getRequestPath().contextPath().value())
            .replaceQuery(null)
            .fragment(null)
            .build();
    String scheme = uriComponents.getScheme();
    uriVariables.put("baseScheme", (scheme != null) ? scheme : "");
    String host = uriComponents.getHost();
    uriVariables.put("baseHost", (host != null) ? host : "");
    // following logic is based on HierarchicalUriComponents#toUriString()
    int port = uriComponents.getPort();
    uriVariables.put("basePort", (port == -1) ? "" : ":" + port);
    String path = uriComponents.getPath();
    if (StringUtils.isNotEmpty(path)) {
      if (path.charAt(0) != PATH_DELIMITER) {
        path = PATH_DELIMITER + path;
      }
    }
    uriVariables.put("basePath", (path != null) ? path : "");
    uriVariables.put("baseUrl", uriComponents.toUriString());
    uriVariables.put("action", (action != null) ? action : "");
    return UriComponentsBuilder.forURIString(Objects.requireNonNull(clientRegistration.getRedirectUri()))
            .buildAndExpand(uriVariables)
            .toUriString();
  }

  /**
   * Creates nonce and its hash for use in OpenID Connect 1.0 Authentication Requests.
   *
   * @param builder where the {@link OidcParameterNames#NONCE} and hash is stored for
   * the authentication request
   * @see <a href=
   * "https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest">3.1.2.1.
   * Authentication Request</a>
   */
  private static void applyNonce(OAuth2AuthorizationRequest.Builder builder) {
    try {
      String nonce = DEFAULT_SECURE_KEY_GENERATOR.generateKey();
      String nonceHash = createHash(nonce);
      builder.attributes((attrs) -> attrs.put(OidcParameterNames.NONCE, nonce));
      builder.additionalParameters((params) -> params.put(OidcParameterNames.NONCE, nonceHash));
    }
    catch (NoSuchAlgorithmException ignored) {
    }
  }

  private static String createHash(String value) throws NoSuchAlgorithmException {
    MessageDigest md = MessageDigest.getInstance("SHA-256");
    byte[] digest = md.digest(value.getBytes(StandardCharsets.US_ASCII));
    return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
  }

}
