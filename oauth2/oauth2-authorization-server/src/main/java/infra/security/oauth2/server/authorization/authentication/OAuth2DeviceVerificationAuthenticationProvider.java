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

package infra.security.oauth2.server.authorization.authentication;

import java.security.Principal;
import java.util.Base64;
import java.util.Collections;
import java.util.Set;
import java.util.function.Predicate;

import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.AuthenticationProvider;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.crypto.keygen.Base64StringKeyGenerator;
import infra.security.crypto.keygen.StringKeyGenerator;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.OAuth2UserCode;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.server.authorization.OAuth2Authorization;
import infra.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import infra.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import infra.security.oauth2.server.authorization.OAuth2AuthorizationService;
import infra.security.oauth2.server.authorization.OAuth2TokenType;
import infra.security.oauth2.server.authorization.client.RegisteredClient;
import infra.security.oauth2.server.authorization.client.RegisteredClientRepository;
import infra.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import infra.security.oauth2.server.authorization.settings.AuthorizationServerSettings;

/**
 * An {@link AuthenticationProvider} implementation for the Device Verification Request
 * (submission of the user code) used in the OAuth 2.0 Device Authorization Grant.
 *
 * @author Steve Riesenberg
 * @see OAuth2DeviceVerificationAuthenticationToken
 * @see OAuth2DeviceAuthorizationRequestAuthenticationProvider
 * @see OAuth2DeviceAuthorizationConsentAuthenticationProvider
 * @see OAuth2DeviceCodeAuthenticationProvider
 * @see RegisteredClientRepository
 * @see OAuth2AuthorizationService
 * @see OAuth2AuthorizationConsentService
 * @see <a target="_blank" href="https://datatracker.ietf.org/doc/html/rfc8628">OAuth 2.0
 * Device Authorization Grant</a>
 * @see <a target="_blank" href=
 * "https://datatracker.ietf.org/doc/html/rfc8628#section-3.3">Section 3.3 User
 * Interaction</a>
 */
public final class OAuth2DeviceVerificationAuthenticationProvider implements AuthenticationProvider {

  static final OAuth2TokenType USER_CODE_TOKEN_TYPE = new OAuth2TokenType(OAuth2ParameterNames.USER_CODE);

  private static final StringKeyGenerator DEFAULT_STATE_GENERATOR = new Base64StringKeyGenerator(
          Base64.getUrlEncoder());

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private final RegisteredClientRepository registeredClientRepository;

  private final OAuth2AuthorizationService authorizationService;

  private final OAuth2AuthorizationConsentService authorizationConsentService;

  private Predicate<OAuth2DeviceVerificationAuthenticationContext> authorizationConsentRequired = OAuth2DeviceVerificationAuthenticationProvider::isAuthorizationConsentRequired;

  /**
   * Constructs an {@code OAuth2DeviceVerificationAuthenticationProvider} using the
   * provided parameters.
   *
   * @param registeredClientRepository the repository of registered clients
   * @param authorizationService the authorization service
   * @param authorizationConsentService the authorization consent service
   */
  public OAuth2DeviceVerificationAuthenticationProvider(RegisteredClientRepository registeredClientRepository,
          OAuth2AuthorizationService authorizationService,
          OAuth2AuthorizationConsentService authorizationConsentService) {
    Assert.notNull(registeredClientRepository, "registeredClientRepository is required");
    Assert.notNull(authorizationService, "authorizationService is required");
    Assert.notNull(authorizationConsentService, "authorizationConsentService is required");
    this.registeredClientRepository = registeredClientRepository;
    this.authorizationService = authorizationService;
    this.authorizationConsentService = authorizationConsentService;
  }

  @Override
  public Authentication authenticate(Authentication authentication) throws AuthenticationException {
    OAuth2DeviceVerificationAuthenticationToken deviceVerificationAuthentication = (OAuth2DeviceVerificationAuthenticationToken) authentication;

    OAuth2Authorization authorization = this.authorizationService
            .findByToken(deviceVerificationAuthentication.getUserCode(), USER_CODE_TOKEN_TYPE);
    if (authorization == null) {
      throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
    }

    if (this.logger.isTraceEnabled()) {
      this.logger.trace("Retrieved authorization with user code");
    }

    OAuth2Authorization.Token<OAuth2UserCode> userCode = authorization.getToken(OAuth2UserCode.class);
    Assert.notNull(userCode, "userCode is required");
    if (!userCode.isActive()) {
      if (!userCode.isInvalidated()) {
        authorization = OAuth2Authorization.from(authorization).invalidate(userCode.getToken()).build();
        this.authorizationService.save(authorization);
        if (this.logger.isWarnEnabled()) {
          this.logger.warn("Invalidated user code used by registered client '{}'", authorization.getRegisteredClientId());
        }
      }
      throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
    }

    Authentication principal = (Authentication) deviceVerificationAuthentication.getPrincipal();
    if (!isPrincipalAuthenticated(principal)) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Did not authenticate device verification request since principal not authenticated");
      }
      throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_REQUEST);
    }

    RegisteredClient registeredClient = this.registeredClientRepository
            .findById(authorization.getRegisteredClientId());
    Assert.notNull(registeredClient, "registeredClient is required");

    if (this.logger.isTraceEnabled()) {
      this.logger.trace("Retrieved registered client");
    }

    Set<String> requestedScopes = authorization.getAttribute(OAuth2ParameterNames.SCOPE);
    if (requestedScopes == null) {
      requestedScopes = Collections.emptySet();
    }

    OAuth2DeviceVerificationAuthenticationContext.Builder authenticationContextBuilder = OAuth2DeviceVerificationAuthenticationContext
            .with(deviceVerificationAuthentication)
            .registeredClient(registeredClient)
            .authorization(authorization);

    OAuth2AuthorizationConsent currentAuthorizationConsent = this.authorizationConsentService
            .findById(registeredClient.getId(), principal.getName());
    if (currentAuthorizationConsent != null) {
      authenticationContextBuilder.authorizationConsent(currentAuthorizationConsent);
    }

    if (this.authorizationConsentRequired.test(authenticationContextBuilder.build())) {
      String state = DEFAULT_STATE_GENERATOR.generateKey();
      authorization = OAuth2Authorization.from(authorization)
              .principalName(principal.getName())
              .attribute(Principal.class.getName(), principal)
              .attribute(OAuth2ParameterNames.STATE, state)
              .build();

      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Generated device authorization consent state");
      }

      this.authorizationService.save(authorization);

      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Saved authorization");
      }

      Set<String> currentAuthorizedScopes = (currentAuthorizationConsent != null)
              ? currentAuthorizationConsent.getScopes() : Collections.emptySet();

      AuthorizationServerSettings authorizationServerSettings = AuthorizationServerContextHolder.getContext()
              .getAuthorizationServerSettings();
      String deviceVerificationUri = authorizationServerSettings.getDeviceVerificationEndpoint();

      return new OAuth2DeviceAuthorizationConsentAuthenticationToken(deviceVerificationUri,
              registeredClient.getClientId(), principal, deviceVerificationAuthentication.getUserCode(), state,
              requestedScopes, currentAuthorizedScopes);
    }

    // @formatter:off
		authorization = OAuth2Authorization.from(authorization)
				.principalName(principal.getName())
				.authorizedScopes(requestedScopes)
				.invalidate(userCode.getToken())
				.attribute(Principal.class.getName(), principal)
				.attributes((attributes) -> attributes.remove(OAuth2ParameterNames.SCOPE))
				.build();
		// @formatter:on
    this.authorizationService.save(authorization);

    if (this.logger.isTraceEnabled()) {
      this.logger.trace("Saved authorization with authorized scopes");
      // This log is kept separate for consistency with other providers
      this.logger.trace("Authenticated device verification request");
    }

    return new OAuth2DeviceVerificationAuthenticationToken(principal,
            deviceVerificationAuthentication.getUserCode(), registeredClient.getClientId());
  }

  @Override
  public boolean supports(Class<?> authentication) {
    return OAuth2DeviceVerificationAuthenticationToken.class.isAssignableFrom(authentication);
  }

  /**
   * Sets the {@code Predicate} used to determine if authorization consent is required.
   *
   * <p>
   * The {@link OAuth2DeviceVerificationAuthenticationContext} gives the predicate
   * access to the {@link OAuth2DeviceVerificationAuthenticationToken}, as well as, the
   * following context attributes:
   * <ul>
   * <li>The {@link RegisteredClient} associated with the device authorization
   * request.</li>
   * <li>The {@link OAuth2Authorization} containing the device authorization request
   * parameters.</li>
   * <li>The {@link OAuth2AuthorizationConsent} previously granted to the
   * {@link RegisteredClient}, or {@code null} if not available.</li>
   * </ul>
   * </p>
   *
   * @param authorizationConsentRequired the {@code Predicate} used to determine if
   * authorization consent is required
   */
  public void setAuthorizationConsentRequired(
          Predicate<OAuth2DeviceVerificationAuthenticationContext> authorizationConsentRequired) {
    Assert.notNull(authorizationConsentRequired, "authorizationConsentRequired is required");
    this.authorizationConsentRequired = authorizationConsentRequired;
  }

  private static boolean isAuthorizationConsentRequired(
          OAuth2DeviceVerificationAuthenticationContext authenticationContext) {

    if (authenticationContext.getAuthorizationConsent() != null && authenticationContext.getAuthorizationConsent()
            .getScopes()
            .containsAll(authenticationContext.getRequestedScopes())) {
      return false;
    }

    return true;
  }

  private static boolean isPrincipalAuthenticated(Authentication principal) {
    return principal != null && !AnonymousAuthenticationToken.class.isAssignableFrom(principal.getClass())
            && principal.isAuthenticated();
  }

}
