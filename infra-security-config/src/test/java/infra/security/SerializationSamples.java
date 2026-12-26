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

package infra.security;

import org.apereo.cas.client.validation.AssertionImpl;
import org.instancio.Instancio;
import org.instancio.InstancioApi;
import org.instancio.InstancioOfClassApi;
import org.instancio.Select;
import org.instancio.generator.Generator;

import java.io.IOException;
import java.io.Serializable;
import java.lang.reflect.Field;
import java.security.Principal;
import java.time.Duration;
import java.time.Instant;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;

import infra.core.ResolvableType;
import infra.security.access.AccessDeniedException;
import infra.security.access.AuthorizationServiceException;
import infra.security.access.hierarchicalroles.CycleInRoleHierarchyException;
import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.authentication.AccountExpiredException;
import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.AuthenticationCredentialsNotFoundException;
import infra.security.authentication.AuthenticationServiceException;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.CredentialsExpiredException;
import infra.security.authentication.DisabledException;
import infra.security.authentication.InsufficientAuthenticationException;
import infra.security.authentication.InternalAuthenticationServiceException;
import infra.security.authentication.LockedException;
import infra.security.authentication.ProviderNotFoundException;
import infra.security.authentication.RememberMeAuthenticationToken;
import infra.security.authentication.TestAuthentication;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import infra.security.authentication.event.AuthenticationFailureCredentialsExpiredEvent;
import infra.security.authentication.event.AuthenticationFailureDisabledEvent;
import infra.security.authentication.event.AuthenticationFailureExpiredEvent;
import infra.security.authentication.event.AuthenticationFailureLockedEvent;
import infra.security.authentication.event.AuthenticationFailureProviderNotFoundEvent;
import infra.security.authentication.event.AuthenticationFailureProxyUntrustedEvent;
import infra.security.authentication.event.AuthenticationFailureServiceExceptionEvent;
import infra.security.authentication.event.AuthenticationSuccessEvent;
import infra.security.authentication.event.InteractiveAuthenticationSuccessEvent;
import infra.security.authentication.event.LogoutSuccessEvent;
import infra.security.authentication.jaas.JaasAuthenticationToken;
import infra.security.authentication.jaas.event.JaasAuthenticationFailedEvent;
import infra.security.authentication.jaas.event.JaasAuthenticationSuccessEvent;
import infra.security.authentication.ott.DefaultOneTimeToken;
import infra.security.authentication.ott.InvalidOneTimeTokenException;
import infra.security.authentication.ott.OneTimeTokenAuthentication;
import infra.security.authentication.ott.OneTimeTokenAuthenticationToken;
import infra.security.authentication.password.CompromisedPasswordException;
import infra.security.authorization.AuthorityAuthorizationDecision;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationDeniedException;
import infra.security.authorization.FactorAuthorizationDecision;
import infra.security.authorization.RequiredFactor;
import infra.security.authorization.RequiredFactorError;
import infra.security.authorization.event.AuthorizationEvent;
import infra.security.authorization.event.AuthorizationGrantedEvent;
import infra.security.cas.authentication.CasAssertionAuthenticationToken;
import infra.security.cas.authentication.CasAuthenticationToken;
import infra.security.cas.authentication.CasServiceTicketAuthenticationToken;
import infra.security.config.annotation.AlreadyBuiltException;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.authority.FactorGrantedAuthority;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextImpl;
import infra.security.core.context.TransientSecurityContext;
import infra.security.core.session.AbstractSessionEvent;
import infra.security.core.session.ReactiveSessionInformation;
import infra.security.core.session.SessionInformation;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UsernameNotFoundException;
import infra.security.ldap.ppolicy.PasswordPolicyControl;
import infra.security.ldap.ppolicy.PasswordPolicyErrorStatus;
import infra.security.ldap.ppolicy.PasswordPolicyException;
import infra.security.ldap.ppolicy.PasswordPolicyResponseControl;
import infra.security.ldap.userdetails.LdapAuthority;
import infra.security.oauth2.client.ClientAuthorizationException;
import infra.security.oauth2.client.ClientAuthorizationRequiredException;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import infra.security.oauth2.client.authentication.OAuth2AuthorizationCodeAuthenticationToken;
import infra.security.oauth2.client.authentication.OAuth2LoginAuthenticationToken;
import infra.security.oauth2.client.authentication.TestOAuth2AuthenticationTokens;
import infra.security.oauth2.client.authentication.TestOAuth2AuthorizationCodeAuthenticationTokens;
import infra.security.oauth2.client.event.OAuth2AuthorizedClientRefreshedEvent;
import infra.security.oauth2.client.oidc.authentication.event.OidcUserRefreshedEvent;
import infra.security.oauth2.client.oidc.authentication.logout.OidcLogoutToken;
import infra.security.oauth2.client.oidc.authentication.logout.TestOidcLogoutTokens;
import infra.security.oauth2.client.oidc.session.OidcSessionInformation;
import infra.security.oauth2.client.oidc.session.TestOidcSessionInformations;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.TestClientRegistrations;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2AuthorizationException;
import infra.security.oauth2.core.OAuth2DeviceCode;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2RefreshToken;
import infra.security.oauth2.core.OAuth2UserCode;
import infra.security.oauth2.core.TestOAuth2AccessTokens;
import infra.security.oauth2.core.TestOAuth2AuthenticatedPrincipals;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationExchange;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationResponse;
import infra.security.oauth2.core.endpoint.TestOAuth2AccessTokenResponses;
import infra.security.oauth2.core.endpoint.TestOAuth2AuthorizationExchanges;
import infra.security.oauth2.core.endpoint.TestOAuth2AuthorizationRequests;
import infra.security.oauth2.core.endpoint.TestOAuth2AuthorizationResponses;
import infra.security.oauth2.core.oidc.OidcIdToken;
import infra.security.oauth2.core.oidc.OidcUserInfo;
import infra.security.oauth2.core.oidc.TestOidcIdTokens;
import infra.security.oauth2.core.oidc.user.DefaultOidcUser;
import infra.security.oauth2.core.oidc.user.OidcUserAuthority;
import infra.security.oauth2.core.oidc.user.TestOidcUsers;
import infra.security.oauth2.core.user.DefaultOAuth2User;
import infra.security.oauth2.core.user.OAuth2UserAuthority;
import infra.security.oauth2.core.user.TestOAuth2Users;
import infra.security.oauth2.jwt.BadJwtException;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.JwtDecoderInitializationException;
import infra.security.oauth2.jwt.JwtEncodingException;
import infra.security.oauth2.jwt.JwtException;
import infra.security.oauth2.jwt.JwtValidationException;
import infra.security.oauth2.jwt.TestJwts;
import infra.security.oauth2.server.authorization.OAuth2Authorization;
import infra.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import infra.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import infra.security.oauth2.server.authorization.OAuth2AuthorizationServerMetadata;
import infra.security.oauth2.server.authorization.OAuth2ClientRegistration;
import infra.security.oauth2.server.authorization.OAuth2TokenIntrospection;
import infra.security.oauth2.server.authorization.OAuth2TokenType;
import infra.security.oauth2.server.authorization.TestOAuth2Authorizations;
import infra.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationGrantAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientCredentialsAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationConsentAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceAuthorizationRequestAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceCodeAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2DeviceVerificationAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2PushedAuthorizationRequestAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeActor;
import infra.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeCompositeAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2TokenIntrospectionAuthenticationToken;
import infra.security.oauth2.server.authorization.authentication.OAuth2TokenRevocationAuthenticationToken;
import infra.security.oauth2.server.authorization.client.RegisteredClient;
import infra.security.oauth2.server.authorization.client.TestRegisteredClients;
import infra.security.oauth2.server.authorization.oidc.OidcClientRegistration;
import infra.security.oauth2.server.authorization.oidc.OidcProviderConfiguration;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcClientRegistrationAuthenticationToken;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationToken;
import infra.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import infra.security.oauth2.server.authorization.settings.ClientSettings;
import infra.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import infra.security.oauth2.server.authorization.settings.TokenSettings;
import infra.security.oauth2.server.authorization.token.OAuth2TokenClaimNames;
import infra.security.oauth2.server.resource.BearerTokenError;
import infra.security.oauth2.server.resource.BearerTokenErrors;
import infra.security.oauth2.server.resource.InvalidBearerTokenException;
import infra.security.oauth2.server.resource.OAuth2ProtectedResourceMetadata;
import infra.security.oauth2.server.resource.authentication.BearerTokenAuthentication;
import infra.security.oauth2.server.resource.authentication.BearerTokenAuthenticationToken;
import infra.security.oauth2.server.resource.authentication.DPoPAuthenticationToken;
import infra.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import infra.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import infra.security.oauth2.server.resource.introspection.OAuth2IntrospectionAuthenticatedPrincipal;
import infra.security.oauth2.server.resource.introspection.OAuth2IntrospectionException;
import infra.security.saml2.Saml2Exception;
import infra.security.saml2.core.Saml2Error;
import infra.security.saml2.core.Saml2X509Credential;
import infra.security.saml2.credentials.TestSaml2X509Credentials;
import infra.security.saml2.provider.service.authentication.DefaultSaml2AuthenticatedPrincipal;
import infra.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import infra.security.saml2.provider.service.authentication.Saml2Authentication;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticationToken;
import infra.security.saml2.provider.service.authentication.Saml2PostAuthenticationRequest;
import infra.security.saml2.provider.service.authentication.Saml2RedirectAuthenticationRequest;
import infra.security.saml2.provider.service.authentication.Saml2ResponseAssertion;
import infra.security.saml2.provider.service.authentication.Saml2ResponseAssertionAccessor;
import infra.security.saml2.provider.service.authentication.TestOpenSamlObjects;
import infra.security.saml2.provider.service.authentication.TestSaml2AuthenticationTokens;
import infra.security.saml2.provider.service.authentication.TestSaml2Authentications;
import infra.security.saml2.provider.service.authentication.TestSaml2LogoutRequests;
import infra.security.saml2.provider.service.authentication.TestSaml2PostAuthenticationRequests;
import infra.security.saml2.provider.service.authentication.TestSaml2RedirectAuthenticationRequests;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutRequest;
import infra.security.saml2.provider.service.registration.OpenSamlAssertingPartyDetails;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import infra.security.web.authentication.AuthenticationFilter;
import infra.security.web.authentication.WebAuthenticationDetails;
import infra.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import infra.security.web.authentication.preauth.PreAuthenticatedCredentialsNotFoundException;
import infra.security.web.authentication.rememberme.CookieTheftException;
import infra.security.web.authentication.rememberme.InvalidCookieException;
import infra.security.web.authentication.rememberme.RememberMeAuthenticationException;
import infra.security.web.authentication.session.SessionAuthenticationException;
import infra.security.web.authentication.session.SessionFixationProtectionEvent;
import infra.security.web.authentication.switchuser.AuthenticationSwitchUserEvent;
import infra.security.web.authentication.www.NonceExpiredException;
import infra.security.web.csrf.DefaultCsrfToken;
import infra.security.web.csrf.InvalidCsrfTokenException;
import infra.security.web.csrf.MissingCsrfTokenException;
import infra.security.web.firewall.RequestRejectedException;
import infra.security.web.savedrequest.DefaultSavedRequest;
import infra.security.web.savedrequest.SimpleSavedRequest;
import infra.security.web.session.HttpSessionCreatedEvent;
import infra.security.web.session.HttpSessionIdChangedEvent;
import infra.security.web.webauthn.api.AttestationConveyancePreference;
import infra.security.web.webauthn.api.AuthenticationExtensionsClientInputs;
import infra.security.web.webauthn.api.AuthenticationExtensionsClientOutputs;
import infra.security.web.webauthn.api.AuthenticatorAssertionResponse;
import infra.security.web.webauthn.api.AuthenticatorAttachment;
import infra.security.web.webauthn.api.AuthenticatorAttestationResponse;
import infra.security.web.webauthn.api.AuthenticatorSelectionCriteria;
import infra.security.web.webauthn.api.AuthenticatorTransport;
import infra.security.web.webauthn.api.Bytes;
import infra.security.web.webauthn.api.COSEAlgorithmIdentifier;
import infra.security.web.webauthn.api.CredProtectAuthenticationExtensionsClientInput;
import infra.security.web.webauthn.api.CredentialPropertiesOutput;
import infra.security.web.webauthn.api.ImmutableAuthenticationExtensionsClientInput;
import infra.security.web.webauthn.api.ImmutableAuthenticationExtensionsClientInputs;
import infra.security.web.webauthn.api.ImmutableAuthenticationExtensionsClientOutputs;
import infra.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import infra.security.web.webauthn.api.PublicKeyCredential;
import infra.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import infra.security.web.webauthn.api.PublicKeyCredentialDescriptor;
import infra.security.web.webauthn.api.PublicKeyCredentialParameters;
import infra.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import infra.security.web.webauthn.api.PublicKeyCredentialRpEntity;
import infra.security.web.webauthn.api.PublicKeyCredentialType;
import infra.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import infra.security.web.webauthn.api.ResidentKeyRequirement;
import infra.security.web.webauthn.api.TestAuthenticationAssertionResponses;
import infra.security.web.webauthn.api.TestAuthenticatorAttestationResponses;
import infra.security.web.webauthn.api.TestBytes;
import infra.security.web.webauthn.api.TestPublicKeyCredentialCreationOptions;
import infra.security.web.webauthn.api.TestPublicKeyCredentialRequestOptions;
import infra.security.web.webauthn.api.TestPublicKeyCredentialUserEntities;
import infra.security.web.webauthn.api.TestPublicKeyCredentials;
import infra.security.web.webauthn.api.UserVerificationRequirement;
import infra.security.web.webauthn.authentication.WebAuthnAuthentication;
import infra.security.web.webauthn.authentication.WebAuthnAuthenticationRequestToken;
import infra.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import infra.security.web.webauthn.management.TestPublicKeyCredentialRpEntities;
import infra.util.ReflectionUtils;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockSession;
import infra.web.mock.api.Cookie;

final class SerializationSamples {

  static final Map<Class<?>, Generator<?>> generatorByClassName = new HashMap<>();

  static final Map<Class<?>, Supplier<InstancioApi<?>>> instancioByClassName = new HashMap<>();

  static {
    UserDetails user = TestAuthentication.user();
    Authentication authentication = TestAuthentication.authenticated(user);
    SecurityContext securityContext = new SecurityContextImpl(authentication);

    instancioByClassName.put(OneTimeTokenAuthenticationToken.class, () -> {
      InstancioOfClassApi<?> instancio = Instancio.of(OneTimeTokenAuthenticationToken.class);
      instancio.supply(Select.all(OneTimeTokenAuthenticationToken.class),
              (r) -> applyDetails(new OneTimeTokenAuthenticationToken("token")));
      return instancio;
    });

    // oauth2-core
    generatorByClassName.put(DefaultOAuth2User.class, (r) -> TestOAuth2Users.create());
    generatorByClassName.put(OAuth2AuthorizationRequest.class,
            (r) -> TestOAuth2AuthorizationRequests.request().build());
    generatorByClassName.put(OAuth2AuthorizationResponse.class,
            (r) -> TestOAuth2AuthorizationResponses.success().build());
    generatorByClassName.put(OAuth2UserAuthority.class, (r) -> new OAuth2UserAuthority(Map.of("username", "user")));
    generatorByClassName.put(OAuth2AuthorizationExchange.class, (r) -> TestOAuth2AuthorizationExchanges.success());
    generatorByClassName.put(OidcUserInfo.class, (r) -> OidcUserInfo.builder().email("email@example.com").build());
    generatorByClassName.put(SessionInformation.class,
            (r) -> new SessionInformation(user, r.alphanumeric(4), new Date(1704378933936L)));
    generatorByClassName.put(ReactiveSessionInformation.class,
            (r) -> new ReactiveSessionInformation(user, r.alphanumeric(4), Instant.ofEpochMilli(1704378933936L)));
    generatorByClassName.put(OAuth2AccessToken.class, (r) -> TestOAuth2AccessTokens.scopes("scope"));
    generatorByClassName.put(OAuth2DeviceCode.class,
            (r) -> new OAuth2DeviceCode("token", Instant.now(), Instant.now().plusSeconds(1)));
    generatorByClassName.put(OAuth2RefreshToken.class,
            (r) -> new OAuth2RefreshToken("refreshToken", Instant.now(), Instant.now().plusSeconds(1)));
    generatorByClassName.put(OAuth2UserCode.class,
            (r) -> new OAuth2UserCode("token", Instant.now(), Instant.now().plusSeconds(1)));
    generatorByClassName.put(ClientRegistration.ClientSettings.class,
            (r) -> ClientRegistration.ClientSettings.builder().build());
    generatorByClassName.put(DefaultOidcUser.class, (r) -> TestOidcUsers.create());
    generatorByClassName.put(OidcUserAuthority.class,
            (r) -> new OidcUserAuthority(TestOidcIdTokens.idToken().build(),
                    new OidcUserInfo(Map.of("claim", "value")), "claim"));
    generatorByClassName.put(OAuth2AuthenticationException.class,
            (r) -> new OAuth2AuthenticationException(new OAuth2Error("error", "description", "uri"), "message",
                    new RuntimeException()));
    generatorByClassName.put(OAuth2AuthorizationException.class,
            (r) -> new OAuth2AuthorizationException(new OAuth2Error("error", "description", "uri"), "message",
                    new RuntimeException()));

    // oauth2-client
    ClientRegistration.Builder clientRegistrationBuilder = TestClientRegistrations.clientRegistration();
    ClientRegistration clientRegistration = clientRegistrationBuilder.build();
    WebAuthenticationDetails details = new WebAuthenticationDetails("remote", "sessionId");
    generatorByClassName.put(ClientRegistration.class, (r) -> clientRegistration);
    generatorByClassName.put(ClientRegistration.ProviderDetails.class,
            (r) -> clientRegistration.getProviderDetails());
    generatorByClassName.put(ClientRegistration.ProviderDetails.UserInfoEndpoint.class,
            (r) -> clientRegistration.getProviderDetails().getUserInfoEndpoint());
    generatorByClassName.put(ClientRegistration.Builder.class, (r) -> clientRegistrationBuilder);
    generatorByClassName.put(OAuth2AuthorizedClient.class,
            (r) -> new OAuth2AuthorizedClient(clientRegistration, "principal", TestOAuth2AccessTokens.noScopes()));
    generatorByClassName.put(OAuth2LoginAuthenticationToken.class, (r) -> {
      var token = new OAuth2LoginAuthenticationToken(clientRegistration,
              TestOAuth2AuthorizationExchanges.success());
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(OAuth2AuthorizationCodeAuthenticationToken.class, (r) -> {
      var token = TestOAuth2AuthorizationCodeAuthenticationTokens.authenticated();
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(OAuth2AuthenticationToken.class, (r) -> {
      var token = TestOAuth2AuthenticationTokens.authenticated();
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(OidcIdToken.class, (r) -> TestOidcIdTokens.idToken().build());
    generatorByClassName.put(OidcLogoutToken.class,
            (r) -> TestOidcLogoutTokens.withSessionId("issuer", "sessionId").issuedAt(Instant.now()).build());
    generatorByClassName.put(OidcSessionInformation.class, (r) -> TestOidcSessionInformations.create());
    generatorByClassName.put(DefaultOAuth2AuthenticatedPrincipal.class, (r) -> {
      OAuth2AuthenticatedPrincipal principal = TestOAuth2AuthenticatedPrincipals.active();
      return new DefaultOAuth2AuthenticatedPrincipal(principal.getName(), principal.getAttributes(),
              (Collection<GrantedAuthority>) principal.getAuthorities());
    });
    generatorByClassName.put(ClientAuthorizationException.class,
            (r) -> new ClientAuthorizationException(new OAuth2Error("error", "description", "uri"), "id", "message",
                    new RuntimeException()));
    generatorByClassName.put(ClientAuthorizationRequiredException.class,
            (r) -> new ClientAuthorizationRequiredException("id"));
    generatorByClassName
            .put(OAuth2AuthorizedClientRefreshedEvent.class, (r) -> new OAuth2AuthorizedClientRefreshedEvent(
                    TestOAuth2AccessTokenResponses.accessTokenResponse().build(),
                    new OAuth2AuthorizedClient(clientRegistration, "principal", TestOAuth2AccessTokens.noScopes())));
    generatorByClassName.put(OidcUserRefreshedEvent.class,
            (r) -> new OidcUserRefreshedEvent(TestOAuth2AccessTokenResponses.accessTokenResponse().build(),
                    TestOidcUsers.create(), TestOidcUsers.create(), authentication));

    // oauth2-jose
    generatorByClassName.put(BadJwtException.class, (r) -> new BadJwtException("token", new RuntimeException()));
    generatorByClassName.put(JwtDecoderInitializationException.class,
            (r) -> new JwtDecoderInitializationException("message", new RuntimeException()));
    generatorByClassName.put(JwtEncodingException.class,
            (r) -> new JwtEncodingException("message", new RuntimeException()));
    generatorByClassName.put(JwtException.class, (r) -> new JwtException("message", new RuntimeException()));
    generatorByClassName.put(JwtValidationException.class,
            (r) -> new JwtValidationException("message", List.of(new OAuth2Error("error", "description", "uri"))));

    // oauth2-jwt
    generatorByClassName.put(Jwt.class, (r) -> TestJwts.user());

    // oauth2-resource-server
    generatorByClassName.put(BearerTokenAuthenticationToken.class, (r) -> {
      var token = new BearerTokenAuthenticationToken("token");
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(BearerTokenAuthentication.class, (r) -> {
      var token = new BearerTokenAuthentication(TestOAuth2AuthenticatedPrincipals.active(),
              TestOAuth2AccessTokens.noScopes(), user.getAuthorities());
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(JwtAuthenticationToken.class, (r) -> {
      var token = new JwtAuthenticationToken(TestJwts.user());
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(BearerTokenError.class, (r) -> BearerTokenErrors.invalidToken("invalid token"));
    generatorByClassName.put(OAuth2IntrospectionAuthenticatedPrincipal.class,
            (r) -> TestOAuth2AuthenticatedPrincipals.active());
    generatorByClassName.put(InvalidBearerTokenException.class,
            (r) -> new InvalidBearerTokenException("description", new RuntimeException()));
    generatorByClassName.put(BadOpaqueTokenException.class,
            (r) -> new BadOpaqueTokenException("message", new RuntimeException()));
    generatorByClassName.put(OAuth2IntrospectionException.class,
            (r) -> new OAuth2IntrospectionException("message", new RuntimeException()));
    generatorByClassName.put(DPoPAuthenticationToken.class,
            (r) -> applyDetails(new DPoPAuthenticationToken("token", "proof", "method", "uri")));
    generatorByClassName.put(OAuth2ProtectedResourceMetadata.class,
            (r) -> OAuth2ProtectedResourceMetadata.builder()
                    .resource("https://localhost/resource")
                    .authorizationServer("https://localhost/authorizationServer")
                    .scope("scope")
                    .bearerMethod("bearerMethod")
                    .resourceName("resourceName")
                    .tlsClientCertificateBoundAccessTokens(true)
                    .build());

    // oauth2-authorization-server
    RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();
    OAuth2Authorization authorization = TestOAuth2Authorizations.authorization(registeredClient).build();
    OAuth2AuthorizationRequest authorizationRequest = authorization
            .getAttribute(OAuth2AuthorizationRequest.class.getName());
    Authentication principal = authorization.getAttribute(Principal.class.getName());
    generatorByClassName.put(RegisteredClient.class, (r) -> registeredClient);
    generatorByClassName.put(OAuth2Authorization.class, (r) -> authorization);
    generatorByClassName.put(OAuth2Authorization.Token.class, (r) -> authorization.getAccessToken());
    generatorByClassName.put(OAuth2AuthorizationCode.class,
            (r) -> new OAuth2AuthorizationCode("code", Instant.now(), Instant.now().plusSeconds(300)));
    generatorByClassName.put(OAuth2AuthorizationConsent.class,
            (r) -> OAuth2AuthorizationConsent.withId("registeredClientId", "principalName")
                    .scope("scope1")
                    .scope("scope2")
                    .build());
    generatorByClassName.put(OAuth2AuthorizationCodeRequestAuthenticationToken.class, (r) -> {
      OAuth2AuthorizationCodeRequestAuthenticationToken authenticationToken = new OAuth2AuthorizationCodeRequestAuthenticationToken(
              "authorizationUri", "clientId", principal, "redirectUri", "state", authorizationRequest.getScopes(),
              authorizationRequest.getAdditionalParameters());
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(OAuth2PushedAuthorizationRequestAuthenticationToken.class, (r) -> {
      OAuth2PushedAuthorizationRequestAuthenticationToken authenticationToken = new OAuth2PushedAuthorizationRequestAuthenticationToken(
              "authorizationUri", "clientId", principal, "redirectUri", "state", authorizationRequest.getScopes(),
              authorizationRequest.getAdditionalParameters());
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(OAuth2AuthorizationGrantAuthenticationToken.class, (r) -> {
      infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken authenticationToken = new infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken(
              "code", principal, "redirectUri", new HashMap<>());
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(
            infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken.class,
            (r) -> {
              infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken token = new infra.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeAuthenticationToken(
                      "code", principal, "https://localhost/callback", Map.of("custom_param", "custom_value"));
              token.setDetails(details);
              return token;
            });
    generatorByClassName.put(OAuth2AuthorizationCodeRequestAuthenticationException.class, (r) -> {
      OAuth2AuthorizationCodeRequestAuthenticationToken authToken = new OAuth2AuthorizationCodeRequestAuthenticationToken(
              "https://localhost/authorize", "clientId", principal, "https://localhost/callback", "state",
              authorizationRequest.getScopes(), authorizationRequest.getAdditionalParameters());
      return new OAuth2AuthorizationCodeRequestAuthenticationException(
              new OAuth2Error("invalid_request", "Missing required parameter", "https://example.com/error"),
              authToken);
    });
    generatorByClassName.put(OAuth2ClientCredentialsAuthenticationToken.class, (r) -> {
      OAuth2ClientCredentialsAuthenticationToken token = new OAuth2ClientCredentialsAuthenticationToken(principal,
              Set.of("scope1", "scope2"), Map.of("custom_param", "custom_value"));
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(OAuth2DeviceCodeAuthenticationToken.class, (r) -> {
      OAuth2DeviceCodeAuthenticationToken token = new OAuth2DeviceCodeAuthenticationToken("device-code",
              principal, Map.of("custom_param", "custom_value"));
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(OAuth2RefreshTokenAuthenticationToken.class, (r) -> {
      OAuth2RefreshTokenAuthenticationToken token = new OAuth2RefreshTokenAuthenticationToken("refresh-token",
              principal, Set.of("scope1", "scope2"), Map.of("custom_param", "custom_value"));
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(OAuth2TokenExchangeAuthenticationToken.class, (r) -> {
      OAuth2TokenExchangeAuthenticationToken token = new OAuth2TokenExchangeAuthenticationToken(
              "urn:ietf:params:oauth:token-type:access_token", "subject-token",
              "urn:ietf:params:oauth:token-type:jwt", principal, "actor-token",
              "urn:ietf:params:oauth:token-type:jwt", Set.of("https://resource.example.com"), Set.of("audience"),
              Set.of("scope1"), Map.of("custom_param", "custom_value"));
      token.setDetails(details);
      return token;
    });
    OAuth2TokenExchangeActor actor = new OAuth2TokenExchangeActor(Map.of(OAuth2TokenClaimNames.ISS,
            "https://issuer.example.com", OAuth2TokenClaimNames.SUB, "actor-subject"));
    generatorByClassName.put(OAuth2TokenExchangeActor.class, (r) -> actor);
    generatorByClassName.put(OAuth2TokenExchangeCompositeAuthenticationToken.class, (r) -> {
      AbstractAuthenticationToken token = new OAuth2TokenExchangeCompositeAuthenticationToken(authentication,
              List.of(actor));
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(OAuth2AuthorizationConsentAuthenticationToken.class, (r) -> {
      OAuth2AuthorizationConsentAuthenticationToken authenticationToken = new OAuth2AuthorizationConsentAuthenticationToken(
              "authorizationUri", "clientId", principal, "state", authorizationRequest.getScopes(),
              authorizationRequest.getAdditionalParameters());
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(OAuth2DeviceAuthorizationRequestAuthenticationToken.class, (r) -> {
      OAuth2DeviceAuthorizationRequestAuthenticationToken authenticationToken = new OAuth2DeviceAuthorizationRequestAuthenticationToken(
              principal, "authorizationUri", authorizationRequest.getScopes(),
              authorizationRequest.getAdditionalParameters());
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(OAuth2DeviceAuthorizationConsentAuthenticationToken.class, (r) -> {
      OAuth2DeviceAuthorizationConsentAuthenticationToken authenticationToken = new OAuth2DeviceAuthorizationConsentAuthenticationToken(
              "authorizationUri", "clientId", principal, "userCode", "state", authorizationRequest.getScopes(),
              authorizationRequest.getAdditionalParameters());
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(OAuth2DeviceVerificationAuthenticationToken.class, (r) -> {
      OAuth2DeviceVerificationAuthenticationToken authenticationToken = new OAuth2DeviceVerificationAuthenticationToken(
              principal, "userCode", new HashMap<>());
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(OAuth2TokenIntrospectionAuthenticationToken.class, (r) -> {
      OAuth2TokenIntrospectionAuthenticationToken authenticationToken = new OAuth2TokenIntrospectionAuthenticationToken(
              "token", principal, "tokenTypeHint", new HashMap<>());
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(OAuth2TokenRevocationAuthenticationToken.class, (r) -> {
      OAuth2TokenRevocationAuthenticationToken authenticationToken = new OAuth2TokenRevocationAuthenticationToken(
              "token", principal, "tokenTypeHint");
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    OAuth2ClientRegistration oauth2ClientRegistration = OAuth2ClientRegistration.builder()
            .grantType(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
            .scope("scope1")
            .redirectUri("https://localhost/oauth2/callback")
            .build();
    generatorByClassName.put(OAuth2ClientRegistration.class, (r) -> oauth2ClientRegistration);
    generatorByClassName.put(OAuth2ClientRegistrationAuthenticationToken.class, (r) -> {
      OAuth2ClientRegistrationAuthenticationToken authenticationToken = new OAuth2ClientRegistrationAuthenticationToken(
              principal, oauth2ClientRegistration);
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    OidcClientRegistration oidcClientRegistration = OidcClientRegistration.builder()
            .grantType(AuthorizationGrantType.AUTHORIZATION_CODE.getValue())
            .scope("scope1")
            .redirectUri("https://localhost/oauth2/callback")
            .build();
    generatorByClassName.put(OidcClientRegistration.class, (r) -> oidcClientRegistration);
    generatorByClassName.put(OidcClientRegistrationAuthenticationToken.class, (r) -> {
      OidcClientRegistrationAuthenticationToken authenticationToken = new OidcClientRegistrationAuthenticationToken(
              principal, oidcClientRegistration);
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(OidcUserInfoAuthenticationToken.class, (r) -> {
      OidcUserInfo userInfo = OidcUserInfo.builder().subject("subject").name("name").build();
      OidcUserInfoAuthenticationToken authenticationToken = new OidcUserInfoAuthenticationToken(principal,
              userInfo);
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(OidcLogoutAuthenticationToken.class, (r) -> {
      OidcIdToken idToken = OidcIdToken.withTokenValue("tokenValue")
              .issuedAt(Instant.now())
              .expiresAt(Instant.now().plusSeconds(60))
              .build();
      OidcLogoutAuthenticationToken authenticationToken = new OidcLogoutAuthenticationToken(idToken, principal,
              "sessionId", "clientId", "postLogoutRedirectUri", "state");
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(OAuth2ClientAuthenticationToken.class, (r) -> {
      OAuth2ClientAuthenticationToken authenticationToken = new OAuth2ClientAuthenticationToken(registeredClient,
              ClientAuthenticationMethod.CLIENT_SECRET_BASIC, "credentials");
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(OAuth2TokenIntrospection.class,
            (r) -> OAuth2TokenIntrospection.builder().active(true).clientId("clientId").build());
    generatorByClassName.put(OAuth2AccessTokenAuthenticationToken.class, (r) -> {
      OAuth2AccessTokenAuthenticationToken authenticationToken = new OAuth2AccessTokenAuthenticationToken(
              registeredClient, principal, authorization.getAccessToken().getToken());
      authenticationToken.setDetails(details);
      return authenticationToken;
    });
    generatorByClassName.put(OAuth2AuthorizationServerMetadata.class,
            (r) -> OAuth2AuthorizationServerMetadata.builder()
                    .issuer("https://localhost")
                    .authorizationEndpoint("https://localhost/oauth2/authorize")
                    .tokenEndpoint("https://localhost/oauth2/token")
                    .responseType("code")
                    .build());
    generatorByClassName.put(OidcProviderConfiguration.class,
            (r) -> OidcProviderConfiguration.builder()
                    .issuer("https://localhost")
                    .authorizationEndpoint("https://localhost/oauth2/authorize")
                    .tokenEndpoint("https://localhost/oauth2/token")
                    .jwkSetUrl("https://localhost/oauth2/jwks")
                    .responseType("code")
                    .subjectType("subjectType")
                    .idTokenSigningAlgorithm("RS256")
                    .build());
    generatorByClassName.put(OAuth2TokenType.class, (r) -> OAuth2TokenType.ACCESS_TOKEN);
    generatorByClassName.put(OAuth2TokenFormat.class, (r) -> OAuth2TokenFormat.SELF_CONTAINED);
    generatorByClassName.put(AuthorizationServerSettings.class,
            (r) -> AuthorizationServerSettings.builder().build());
    generatorByClassName.put(ClientSettings.class, (r) -> ClientSettings.builder().build());
    generatorByClassName.put(TokenSettings.class, (r) -> TokenSettings.builder().build());

    // config
    generatorByClassName.put(AlreadyBuiltException.class, (r) -> new AlreadyBuiltException("message"));

    generatorByClassName.put(RememberMeAuthenticationToken.class, (r) -> {
      RememberMeAuthenticationToken token = new RememberMeAuthenticationToken("key", user, user.getAuthorities());
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(FactorGrantedAuthority.class,
            (r) -> FactorGrantedAuthority.withAuthority("profile:read").issuedAt(Instant.now()).build());
    generatorByClassName.put(UsernamePasswordAuthenticationToken.class, (r) -> {
      var token = UsernamePasswordAuthenticationToken.unauthenticated(user, "creds");
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(JaasAuthenticationToken.class, (r) -> {
      var token = new JaasAuthenticationToken(user, "creds", null);
      token.setDetails(details);
      return token;
    });

    generatorByClassName.put(OneTimeTokenAuthentication.class,
            (r) -> applyDetails(new OneTimeTokenAuthentication("username", authentication.getAuthorities())));
    generatorByClassName.put(AccessDeniedException.class,
            (r) -> new AccessDeniedException("access denied", new RuntimeException()));
    generatorByClassName.put(AuthorizationServiceException.class,
            (r) -> new AuthorizationServiceException("access denied", new RuntimeException()));
    generatorByClassName.put(AccountExpiredException.class,
            (r) -> new AccountExpiredException("error", new RuntimeException()));
    generatorByClassName.put(AuthenticationCredentialsNotFoundException.class,
            (r) -> new AuthenticationCredentialsNotFoundException("error", new RuntimeException()));
    generatorByClassName.put(AuthenticationServiceException.class,
            (r) -> new AuthenticationServiceException("error", new RuntimeException()));
    generatorByClassName.put(BadCredentialsException.class,
            (r) -> new BadCredentialsException("error", new RuntimeException()));
    generatorByClassName.put(CredentialsExpiredException.class,
            (r) -> new CredentialsExpiredException("error", new RuntimeException()));
    generatorByClassName.put(DisabledException.class,
            (r) -> new DisabledException("error", new RuntimeException()));
    generatorByClassName.put(InsufficientAuthenticationException.class,
            (r) -> new InsufficientAuthenticationException("error", new RuntimeException()));
    generatorByClassName.put(InternalAuthenticationServiceException.class,
            (r) -> new InternalAuthenticationServiceException("error", new RuntimeException()));
    generatorByClassName.put(LockedException.class, (r) -> new LockedException("error", new RuntimeException()));
    generatorByClassName.put(ProviderNotFoundException.class, (r) -> new ProviderNotFoundException("error"));
    generatorByClassName.put(InvalidOneTimeTokenException.class, (r) -> new InvalidOneTimeTokenException("error"));
    generatorByClassName.put(CompromisedPasswordException.class,
            (r) -> new CompromisedPasswordException("error", new RuntimeException()));
    generatorByClassName.put(UsernameNotFoundException.class,
            (r) -> new UsernameNotFoundException("error", new RuntimeException()));
    generatorByClassName.put(TestingAuthenticationToken.class,
            (r) -> applyDetails(new TestingAuthenticationToken("username", "password")));
    generatorByClassName.put(AuthenticationFailureBadCredentialsEvent.class,
            (r) -> new AuthenticationFailureBadCredentialsEvent(authentication,
                    new BadCredentialsException("message")));
    generatorByClassName.put(AuthenticationFailureCredentialsExpiredEvent.class,
            (r) -> new AuthenticationFailureCredentialsExpiredEvent(authentication,
                    new CredentialsExpiredException("message")));
    generatorByClassName.put(AuthenticationFailureDisabledEvent.class,
            (r) -> new AuthenticationFailureDisabledEvent(authentication, new DisabledException("message")));
    generatorByClassName.put(AuthenticationFailureExpiredEvent.class,
            (r) -> new AuthenticationFailureExpiredEvent(authentication, new AccountExpiredException("message")));
    generatorByClassName.put(AuthenticationFailureLockedEvent.class,
            (r) -> new AuthenticationFailureLockedEvent(authentication, new LockedException("message")));
    generatorByClassName.put(AuthenticationFailureProviderNotFoundEvent.class,
            (r) -> new AuthenticationFailureProviderNotFoundEvent(authentication,
                    new ProviderNotFoundException("message")));
    generatorByClassName.put(AuthenticationFailureProxyUntrustedEvent.class,
            (r) -> new AuthenticationFailureProxyUntrustedEvent(authentication,
                    new AuthenticationServiceException("message")));
    generatorByClassName.put(AuthenticationFailureServiceExceptionEvent.class,
            (r) -> new AuthenticationFailureServiceExceptionEvent(authentication,
                    new AuthenticationServiceException("message")));
    generatorByClassName.put(AuthenticationSuccessEvent.class,
            (r) -> new AuthenticationSuccessEvent(authentication));
    generatorByClassName.put(InteractiveAuthenticationSuccessEvent.class,
            (r) -> new InteractiveAuthenticationSuccessEvent(authentication, AuthenticationFilter.class));
    generatorByClassName.put(LogoutSuccessEvent.class, (r) -> new LogoutSuccessEvent(authentication));
    generatorByClassName.put(JaasAuthenticationFailedEvent.class,
            (r) -> new JaasAuthenticationFailedEvent(authentication, new RuntimeException("message")));
    generatorByClassName.put(JaasAuthenticationSuccessEvent.class,
            (r) -> new JaasAuthenticationSuccessEvent(authentication));
    generatorByClassName.put(AbstractSessionEvent.class, (r) -> new AbstractSessionEvent(securityContext));
    generatorByClassName.put(TransientSecurityContext.class, (r) -> new TransientSecurityContext(authentication));
    generatorByClassName.put(AuthorizationDeniedException.class,
            (r) -> new AuthorizationDeniedException("message", new AuthorizationDecision(false)));
    generatorByClassName.put(AuthorizationDecision.class, (r) -> new AuthorizationDecision(true));
    generatorByClassName.put(AuthorityAuthorizationDecision.class,
            (r) -> new AuthorityAuthorizationDecision(true, AuthorityUtils.createAuthorityList("ROLE_USER")));
    RequiredFactor factor = RequiredFactor.withAuthority("authority").validDuration(Duration.ofSeconds(5)).build();
    generatorByClassName.put(RequiredFactor.class, (r) -> factor);
    RequiredFactorError error = RequiredFactorError.createMissing(factor);
    generatorByClassName.put(RequiredFactorError.class, (r) -> error);
    generatorByClassName.put(FactorAuthorizationDecision.class,
            (r) -> new FactorAuthorizationDecision(List.of(error)));
    generatorByClassName.put(CycleInRoleHierarchyException.class, (r) -> new CycleInRoleHierarchyException());
    generatorByClassName.put(AuthorizationEvent.class,
            (r) -> new AuthorizationEvent(new SerializableSupplier<>(authentication), "source",
                    new AuthorizationDecision(true)));
    generatorByClassName.put(AuthorizationGrantedEvent.class,
            (r) -> new AuthorizationGrantedEvent<>(new SerializableSupplier<>(authentication), "source",
                    new AuthorizationDecision(true)));
    instancioByClassName.put(AuthorizationGrantedEvent.class, () -> {
      InstancioOfClassApi<?> instancio = Instancio.of(AuthorizationGrantedEvent.class);
      instancio.withTypeParameters(String.class);
      instancio.supply(Select.all(AuthorizationGrantedEvent.class),
              generatorByClassName.get(AuthorizationGrantedEvent.class));
      return instancio;
    });

    // cas
    generatorByClassName.put(CasServiceTicketAuthenticationToken.class, (r) -> {
      CasServiceTicketAuthenticationToken token = CasServiceTicketAuthenticationToken.stateless("creds");
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(CasAuthenticationToken.class, (r) -> {
      var token = new CasAuthenticationToken("key", user, "Password", user.getAuthorities(), user,
              new AssertionImpl("test"));
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(CasAssertionAuthenticationToken.class, (r) -> {
      var token = new CasAssertionAuthenticationToken(new AssertionImpl("test"), "ticket");
      token.setDetails(details);
      return token;
    });

    // ldap
    generatorByClassName.put(LdapAuthority.class,
            (r) -> new LdapAuthority("USER", "username", Map.of("attribute", List.of("value1", "value2"))));
    generatorByClassName.put(PasswordPolicyException.class,
            (r) -> new PasswordPolicyException(PasswordPolicyErrorStatus.INSUFFICIENT_PASSWORD_QUALITY));
    generatorByClassName.put(PasswordPolicyControl.class, (r) -> new PasswordPolicyControl(true));
    generatorByClassName.put(PasswordPolicyResponseControl.class, (r) -> {
      byte[] encodedResponse = { 0x30, 0x05, (byte) 0xA0, 0x03, (byte) 0xA0, 0x1, 0x21 };
      return new PasswordPolicyResponseControl(encodedResponse);
    });

    // saml2-service-provider
    generatorByClassName.put(Saml2AuthenticationException.class,
            (r) -> new Saml2AuthenticationException(new Saml2Error("code", "descirption"), "message",
                    new IOException("fail")));
    generatorByClassName.put(Saml2Exception.class, (r) -> new Saml2Exception("message", new IOException("fail")));
    generatorByClassName.put(DefaultSaml2AuthenticatedPrincipal.class,
            (r) -> TestSaml2Authentications.authentication().getPrincipal());
    Saml2Authentication saml2 = TestSaml2Authentications.authentication();
    generatorByClassName.put(Saml2Authentication.class, (r) -> applyDetails(saml2));
    Saml2ResponseAssertionAccessor assertion = Saml2ResponseAssertion.withResponseValue("response")
            .nameId("name")
            .sessionIndexes(List.of("id"))
            .attributes(Map.of("key", List.of("value")))
            .build();
    generatorByClassName.put(Saml2ResponseAssertion.class, (r) -> assertion);
    generatorByClassName.put(Saml2AssertionAuthentication.class, (r) -> applyDetails(
            new Saml2AssertionAuthentication(assertion, authentication.getAuthorities(), "id")));
    generatorByClassName.put(Saml2PostAuthenticationRequest.class,
            (r) -> TestSaml2PostAuthenticationRequests.create());
    generatorByClassName.put(Saml2RedirectAuthenticationRequest.class,
            (r) -> TestSaml2RedirectAuthenticationRequests.create());
    generatorByClassName.put(Saml2X509Credential.class,
            (r) -> TestSaml2X509Credentials.relyingPartyVerifyingCredential());
    generatorByClassName.put(RelyingPartyRegistration.AssertingPartyDetails.class,
            (r) -> TestRelyingPartyRegistrations.full().build().getAssertingPartyMetadata());
    generatorByClassName.put(RelyingPartyRegistration.class, (r) -> TestRelyingPartyRegistrations.full().build());
    generatorByClassName.put(Saml2AuthenticationToken.class, (r) -> {
      Saml2AuthenticationToken token = TestSaml2AuthenticationTokens.tokenRequested();
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(Saml2LogoutRequest.class, (r) -> TestSaml2LogoutRequests.create());
    generatorByClassName.put(OpenSamlAssertingPartyDetails.class,
            (r) -> OpenSamlAssertingPartyDetails
                    .withEntityDescriptor(
                            TestOpenSamlObjects.entityDescriptor(TestRelyingPartyRegistrations.full().build()))
                    .build());

    // web
    generatorByClassName.put(AnonymousAuthenticationToken.class, (r) -> {
      Collection<GrantedAuthority> authorities = AuthorityUtils.createAuthorityList("ROLE_USER");
      return applyDetails(new AnonymousAuthenticationToken("key", "username", authorities));
    });
    generatorByClassName.put(PreAuthenticatedAuthenticationToken.class, (r) -> {
      PreAuthenticatedAuthenticationToken token = new PreAuthenticatedAuthenticationToken(user, "creds",
              user.getAuthorities());
      token.setDetails(details);
      return token;
    });
    generatorByClassName.put(PreAuthenticatedCredentialsNotFoundException.class,
            (r) -> new PreAuthenticatedCredentialsNotFoundException("message", new IOException("fail")));
    generatorByClassName.put(CookieTheftException.class, (r) -> new CookieTheftException("message"));
    generatorByClassName.put(InvalidCookieException.class, (r) -> new InvalidCookieException("message"));
    generatorByClassName.put(RememberMeAuthenticationException.class,
            (r) -> new RememberMeAuthenticationException("message", new IOException("fail")));
    generatorByClassName.put(SessionAuthenticationException.class,
            (r) -> new SessionAuthenticationException("message"));
    generatorByClassName.put(NonceExpiredException.class,
            (r) -> new NonceExpiredException("message", new IOException("fail")));
    generatorByClassName.put(infra.security.web.csrf.CsrfException.class, (r) -> new infra.security.web.csrf.CsrfException("message"));
    generatorByClassName.put(InvalidCsrfTokenException.class,
            (r) -> new InvalidCsrfTokenException(new infra.security.web.csrf.DefaultCsrfToken("header", "parameter", "token"), "token"));
    generatorByClassName.put(MissingCsrfTokenException.class, (r) -> new MissingCsrfTokenException("token"));
    generatorByClassName.put(DefaultCsrfToken.class,
            (r) -> new DefaultCsrfToken("header", "parameter",
                    "token"));
    generatorByClassName.put(RequestRejectedException.class, (r) -> new RequestRejectedException("message"));
    generatorByClassName.put(SessionFixationProtectionEvent.class,
            (r) -> new SessionFixationProtectionEvent(authentication, "old", "new"));
    generatorByClassName.put(AuthenticationSwitchUserEvent.class,
            (r) -> new AuthenticationSwitchUserEvent(authentication, user));
    generatorByClassName.put(HttpSessionCreatedEvent.class,
            (r) -> new HttpSessionCreatedEvent(new MockSession()));
    generatorByClassName.put(SimpleSavedRequest.class, (r) -> {
      MockRequest request = new MockRequest("GET", "/uri");
      request.setQueryString("query=string");
      request.setScheme("https");
      request.setServerName("localhost");
      request.setServerPort(80);
      request.setRequestURI("/uri");
      request.setCookies(new Cookie("name", "value"));
      request.addHeader("header", "value");
      request.addParameter("parameter", "value");
      request.addPreferredLocale(Locale.ENGLISH);
      return new SimpleSavedRequest(new DefaultSavedRequest(new MockServerHttpExchange(request), "continue"));
    });

    generatorByClassName.put(HttpSessionIdChangedEvent.class,
            (r) -> new HttpSessionIdChangedEvent(new MockSession(), "1"));

    // webauthn
    CredProtectAuthenticationExtensionsClientInput.CredProtect credProtect = new CredProtectAuthenticationExtensionsClientInput.CredProtect(
            CredProtectAuthenticationExtensionsClientInput.CredProtect.ProtectionPolicy.USER_VERIFICATION_OPTIONAL,
            true);
    Bytes id = TestBytes.get();
    AuthenticationExtensionsClientInputs inputs = new ImmutableAuthenticationExtensionsClientInputs(
            ImmutableAuthenticationExtensionsClientInput.credProps);
    // @formatter:off
		PublicKeyCredentialDescriptor descriptor = PublicKeyCredentialDescriptor.builder()
				.id(id)
				.type(PublicKeyCredentialType.PUBLIC_KEY)
				.transports(Set.of(AuthenticatorTransport.USB))
				.build();
		// @formatter:on
    generatorByClassName.put(AuthenticatorTransport.class, (a) -> AuthenticatorTransport.USB);
    generatorByClassName.put(PublicKeyCredentialType.class, (k) -> PublicKeyCredentialType.PUBLIC_KEY);
    generatorByClassName.put(UserVerificationRequirement.class, (r) -> UserVerificationRequirement.REQUIRED);
    generatorByClassName.put(CredProtectAuthenticationExtensionsClientInput.CredProtect.class, (c) -> credProtect);
    generatorByClassName.put(CredProtectAuthenticationExtensionsClientInput.class,
            (c) -> new CredProtectAuthenticationExtensionsClientInput(credProtect));
    generatorByClassName.put(ImmutableAuthenticationExtensionsClientInputs.class, (i) -> inputs);
    Field credPropsField = ReflectionUtils.findField(ImmutableAuthenticationExtensionsClientInput.class,
            "credProps");
    generatorByClassName.put(credPropsField.getType(),
            (i) -> ImmutableAuthenticationExtensionsClientInput.credProps);
    generatorByClassName.put(Bytes.class, (b) -> id);
    generatorByClassName.put(PublicKeyCredentialDescriptor.class, (d) -> descriptor);
    // @formatter:off
		generatorByClassName.put(PublicKeyCredentialRequestOptions.class, (o) -> TestPublicKeyCredentialRequestOptions.create()
				.extensions(inputs)
				.allowCredentials(List.of(descriptor))
				.build()
		);

		CredentialPropertiesOutput credentialOutput = new CredentialPropertiesOutput(false);
		AuthenticationExtensionsClientOutputs outputs = new ImmutableAuthenticationExtensionsClientOutputs(credentialOutput);
		AuthenticatorAssertionResponse response = TestAuthenticationAssertionResponses.createAuthenticatorAssertionResponse()
				.build();
		PublicKeyCredential<AuthenticatorAssertionResponse> credential = TestPublicKeyCredentials.createPublicKeyCredential(
						response, outputs)
				.build();
		RelyingPartyAuthenticationRequest authRequest = new RelyingPartyAuthenticationRequest(
				TestPublicKeyCredentialRequestOptions.create().build(),
				credential
		);
		WebAuthnAuthenticationRequestToken requestToken = new WebAuthnAuthenticationRequestToken(authRequest);
		requestToken.setDetails(details);
		generatorByClassName.put(CredentialPropertiesOutput.class, (o) -> credentialOutput);
		generatorByClassName.put(ImmutableAuthenticationExtensionsClientOutputs.class, (o) -> outputs);
		generatorByClassName.put(AuthenticatorAssertionResponse.class, (r) -> response);
		generatorByClassName.put(AuthenticatorAttestationResponse.class,
				(r) -> TestAuthenticatorAttestationResponses.createAuthenticatorAttestationResponse().build());
		generatorByClassName.put(RelyingPartyAuthenticationRequest.class, (r) -> authRequest);
		generatorByClassName.put(PublicKeyCredential.class, (r) -> credential);
		generatorByClassName.put(WebAuthnAuthenticationRequestToken.class, (r) -> requestToken);
		generatorByClassName.put(AuthenticatorAttachment.class, (r) -> AuthenticatorAttachment.PLATFORM);
		// @formatter:on
    generatorByClassName.put(ImmutablePublicKeyCredentialUserEntity.class,
            (r) -> TestPublicKeyCredentialUserEntities.userEntity().id(TestBytes.get()).build());
    generatorByClassName.put(WebAuthnAuthentication.class, (r) -> {
      PublicKeyCredentialUserEntity userEntity = TestPublicKeyCredentialUserEntities.userEntity()
              .id(TestBytes.get())
              .build();
      List<GrantedAuthority> authorities = AuthorityUtils.createAuthorityList("ROLE_USER");
      WebAuthnAuthentication webAuthnAuthentication = new WebAuthnAuthentication(userEntity, authorities);
      webAuthnAuthentication.setDetails(details);
      return webAuthnAuthentication;
    });
    // @formatter:on

    generatorByClassName.put(CredentialPropertiesOutput.ExtensionOutput.class,
            (r) -> new CredentialPropertiesOutput(true).getOutput());

    AttestationConveyancePreference attestationConveyancePreference = AttestationConveyancePreference.DIRECT;
    ResidentKeyRequirement residentKeyRequirement = ResidentKeyRequirement.REQUIRED;
    AuthenticatorSelectionCriteria authenticatorSelectionCriteria = AuthenticatorSelectionCriteria.builder()
            .authenticatorAttachment(AuthenticatorAttachment.PLATFORM)
            .residentKey(residentKeyRequirement)
            .userVerification(UserVerificationRequirement.REQUIRED)
            .build();
    PublicKeyCredentialParameters publicKeyCredentialParameters = PublicKeyCredentialParameters.RS256;
    PublicKeyCredentialRpEntity publicKeyCredentialRpEntity = TestPublicKeyCredentialRpEntities.createRpEntity()
            .build();

    generatorByClassName.put(AttestationConveyancePreference.class, (r) -> attestationConveyancePreference);
    generatorByClassName.put(ResidentKeyRequirement.class, (r) -> residentKeyRequirement);
    generatorByClassName.put(AuthenticatorSelectionCriteria.class, (r) -> authenticatorSelectionCriteria);
    generatorByClassName.put(COSEAlgorithmIdentifier.class, ((r) -> COSEAlgorithmIdentifier.RS256));
    generatorByClassName.put(PublicKeyCredentialParameters.class, (r) -> publicKeyCredentialParameters);
    generatorByClassName.put(PublicKeyCredentialRpEntity.class, (r) -> publicKeyCredentialRpEntity);
    generatorByClassName.put(PublicKeyCredentialCreationOptions.class,
            (o) -> TestPublicKeyCredentialCreationOptions.createPublicKeyCredentialCreationOptions()
                    .extensions(inputs)
                    .attestation(attestationConveyancePreference)
                    .authenticatorSelection(authenticatorSelectionCriteria)
                    .challenge(TestBytes.get())
                    .excludeCredentials(List.of(descriptor))
                    .rp(publicKeyCredentialRpEntity)
                    .pubKeyCredParams(publicKeyCredentialParameters)
                    .timeout(Duration.ofMinutes(5))
                    .user(TestPublicKeyCredentialUserEntities.userEntity().id(TestBytes.get()).build())
                    .build());

    // One-Time Token
    DefaultOneTimeToken oneTimeToken = new DefaultOneTimeToken(UUID.randomUUID().toString(), "user",
            Instant.now().plusSeconds(300));
    generatorByClassName.put(DefaultOneTimeToken.class, (t) -> oneTimeToken);
  }

  private SerializationSamples() {

  }

  static InstancioApi<?> instancioWithDefaults(Class<?> clazz) {
    if (instancioByClassName.containsKey(clazz)) {
      return instancioByClassName.get(clazz).get();
    }
    InstancioOfClassApi<?> instancio = Instancio.of(clazz);
    ResolvableType[] generics = ResolvableType.forClass(clazz).getGenerics();
    for (ResolvableType type : generics) {
      instancio.withTypeParameters(type.resolve());
    }
    if (generatorByClassName.containsKey(clazz)) {
      instancio.supply(Select.all(clazz), generatorByClassName.get(clazz));
    }
    return instancio;
  }

  private static <T extends AbstractAuthenticationToken> T applyDetails(T authentication) {
    WebAuthenticationDetails details = new WebAuthenticationDetails("remote", "sessionId");
    authentication.setDetails(details);
    return authentication;
  }

  @SuppressWarnings("serial")
  private static final class SerializableSupplier<T> implements Supplier<T>, Serializable {

    private final T value;

    SerializableSupplier(T value) {
      this.value = value;
    }

    @Override
    public T get() {
      return this.value;
    }

  }

}
