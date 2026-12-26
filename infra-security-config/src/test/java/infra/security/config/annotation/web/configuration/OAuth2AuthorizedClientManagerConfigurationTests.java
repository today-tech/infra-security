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

package infra.security.config.annotation.web.configuration;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.config.oauth2.client.CommonOAuth2Provider;
import infra.security.config.test.InfraTestContext;
import infra.security.oauth2.client.AuthorizationCodeOAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.ClientAuthorizationRequiredException;
import infra.security.oauth2.client.ClientCredentialsOAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.JwtBearerOAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.OAuth2AuthorizationContext;
import infra.security.oauth2.client.OAuth2AuthorizeRequest;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.OAuth2AuthorizedClientManager;
import infra.security.oauth2.client.RefreshTokenOAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.TokenExchangeOAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.endpoint.AbstractOAuth2AuthorizationGrantRequest;
import infra.security.oauth2.client.endpoint.JwtBearerGrantRequest;
import infra.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import infra.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import infra.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import infra.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest;
import infra.security.oauth2.client.endpoint.TokenExchangeGrantRequest;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import infra.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.OAuth2AuthorizationException;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.TestOAuth2RefreshTokens;
import infra.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import infra.security.oauth2.core.endpoint.TestOAuth2AccessTokenResponses;
import infra.security.oauth2.jwt.JoseHeaderNames;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.JwtClaimNames;
import infra.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link OAuth2ClientConfiguration.OAuth2AuthorizedClientManagerConfiguration}.
 *
 * @author Joe Grandja
 * @author Steve Riesenberg
 */
public class OAuth2AuthorizedClientManagerConfigurationTests {

  private static OAuth2AccessTokenResponseClient<? super AbstractOAuth2AuthorizationGrantRequest> MOCK_RESPONSE_CLIENT;

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  private OAuth2AuthorizedClientManager authorizedClientManager;

  @Autowired
  private ClientRegistrationRepository clientRegistrationRepository;

  @Autowired
  private OAuth2AuthorizedClientRepository authorizedClientRepository;

  @Autowired(required = false)
  private AuthorizationCodeOAuth2AuthorizedClientProvider authorizationCodeAuthorizedClientProvider;

  private MockRequest request;

  private MockResponse response;

  @BeforeEach
  @SuppressWarnings("unchecked")
  public void setUp() {
    MOCK_RESPONSE_CLIENT = mock(OAuth2AccessTokenResponseClient.class);
    this.request = new MockRequest();
    this.response = new MockResponse();
  }

  @Test
  public void loadContextWhenOAuth2ClientEnabledThenConfigured() {
    this.spring.register(MinimalOAuth2ClientConfig.class).autowire();
    assertThat(this.authorizedClientManager).isNotNull();
  }

  @Test
  public void authorizeWhenAuthorizationCodeAuthorizedClientProviderBeanThenUsed() {
    this.spring.register(CustomAuthorizedClientProvidersConfig.class).autowire();

    TestingAuthenticationToken authentication = new TestingAuthenticationToken("user", null);
    // @formatter:off
		OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
				.withClientRegistrationId("google")
				.principal(authentication)
				.attribute(ServerHttpExchange.class.getName(), this.request)
				.attribute(MockResponse.class.getName(), this.response)
				.build();
		assertThatExceptionOfType(ClientAuthorizationRequiredException.class)
				.isThrownBy(() -> this.authorizedClientManager.authorize(authorizeRequest))
				.extracting(OAuth2AuthorizationException::getError)
				.extracting(OAuth2Error::getErrorCode)
				.isEqualTo("client_authorization_required");
		// @formatter:on

    verify(this.authorizationCodeAuthorizedClientProvider).authorize(any(OAuth2AuthorizationContext.class));
  }

  @Test
  public void authorizeWhenRefreshTokenAccessTokenResponseClientBeanThenUsed() {
    this.spring.register(CustomAccessTokenResponseClientsConfig.class).autowire();
    testRefreshTokenGrant();
  }

  @Test
  public void authorizeWhenRefreshTokenAuthorizedClientProviderBeanThenUsed() {
    this.spring.register(CustomAuthorizedClientProvidersConfig.class).autowire();
    testRefreshTokenGrant();
  }

  private void testRefreshTokenGrant() {
    OAuth2AccessTokenResponse accessTokenResponse = TestOAuth2AccessTokenResponses.accessTokenResponse().build();
    given(MOCK_RESPONSE_CLIENT.getTokenResponse(any(OAuth2RefreshTokenGrantRequest.class)))
            .willReturn(accessTokenResponse);

    TestingAuthenticationToken authentication = new TestingAuthenticationToken("user", null);
    ClientRegistration clientRegistration = this.clientRegistrationRepository.findByRegistrationId("google");
    OAuth2AuthorizedClient existingAuthorizedClient = new OAuth2AuthorizedClient(clientRegistration,
            authentication.getName(), getExpiredAccessToken(), TestOAuth2RefreshTokens.refreshToken());
    this.authorizedClientRepository.saveAuthorizedClient(existingAuthorizedClient, authentication, new MockServerHttpExchange(this.request, this.response));
    // @formatter:off
		OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
				.withAuthorizedClient(existingAuthorizedClient)
				.principal(authentication)
				.attribute(ServerHttpExchange.class.getName(), this.request)
				.attribute(MockResponse.class.getName(), this.response)
				.build();
		// @formatter:on
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientManager.authorize(authorizeRequest);
    assertThat(authorizedClient).isNotNull();

    ArgumentCaptor<OAuth2RefreshTokenGrantRequest> grantRequestCaptor = ArgumentCaptor
            .forClass(OAuth2RefreshTokenGrantRequest.class);
    verify(MOCK_RESPONSE_CLIENT).getTokenResponse(grantRequestCaptor.capture());

    OAuth2RefreshTokenGrantRequest grantRequest = grantRequestCaptor.getValue();
    assertThat(grantRequest.getClientRegistration().getRegistrationId())
            .isEqualTo(clientRegistration.getRegistrationId());
    assertThat(grantRequest.getGrantType()).isEqualTo(AuthorizationGrantType.REFRESH_TOKEN);
    assertThat(grantRequest.getAccessToken()).isEqualTo(existingAuthorizedClient.getAccessToken());
    assertThat(grantRequest.getRefreshToken()).isEqualTo(existingAuthorizedClient.getRefreshToken());
  }

  @Test
  public void authorizeWhenClientCredentialsAccessTokenResponseClientBeanThenUsed() {
    this.spring.register(CustomAccessTokenResponseClientsConfig.class).autowire();
    testClientCredentialsGrant();
  }

  @Test
  public void authorizeWhenClientCredentialsAuthorizedClientProviderBeanThenUsed() {
    this.spring.register(CustomAuthorizedClientProvidersConfig.class).autowire();
    testClientCredentialsGrant();
  }

  private void testClientCredentialsGrant() {
    OAuth2AccessTokenResponse accessTokenResponse = TestOAuth2AccessTokenResponses.accessTokenResponse().build();
    given(MOCK_RESPONSE_CLIENT.getTokenResponse(any(OAuth2ClientCredentialsGrantRequest.class)))
            .willReturn(accessTokenResponse);

    TestingAuthenticationToken authentication = new TestingAuthenticationToken("user", null);
    ClientRegistration clientRegistration = this.clientRegistrationRepository.findByRegistrationId("github");
    // @formatter:off
		OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
				.withClientRegistrationId(clientRegistration.getRegistrationId())
				.principal(authentication)
				.attribute(ServerHttpExchange.class.getName(), this.request)
				.attribute(MockResponse.class.getName(), this.response)
				.build();
		// @formatter:on
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientManager.authorize(authorizeRequest);
    assertThat(authorizedClient).isNotNull();

    ArgumentCaptor<OAuth2ClientCredentialsGrantRequest> grantRequestCaptor = ArgumentCaptor
            .forClass(OAuth2ClientCredentialsGrantRequest.class);
    verify(MOCK_RESPONSE_CLIENT).getTokenResponse(grantRequestCaptor.capture());

    OAuth2ClientCredentialsGrantRequest grantRequest = grantRequestCaptor.getValue();
    assertThat(grantRequest.getClientRegistration().getRegistrationId())
            .isEqualTo(clientRegistration.getRegistrationId());
    assertThat(grantRequest.getGrantType()).isEqualTo(AuthorizationGrantType.CLIENT_CREDENTIALS);
  }

  @Test
  public void authorizeWhenJwtBearerAccessTokenResponseClientBeanThenUsed() {
    this.spring.register(CustomAccessTokenResponseClientsConfig.class).autowire();
    testJwtBearerGrant();
  }

  @Test
  public void authorizeWhenJwtBearerAuthorizedClientProviderBeanThenUsed() {
    this.spring.register(CustomAuthorizedClientProvidersConfig.class).autowire();
    testJwtBearerGrant();
  }

  private void testJwtBearerGrant() {
    OAuth2AccessTokenResponse accessTokenResponse = TestOAuth2AccessTokenResponses.accessTokenResponse().build();
    given(MOCK_RESPONSE_CLIENT.getTokenResponse(any(JwtBearerGrantRequest.class))).willReturn(accessTokenResponse);

    JwtAuthenticationToken authentication = new JwtAuthenticationToken(getJwt());
    ClientRegistration clientRegistration = this.clientRegistrationRepository.findByRegistrationId("okta");
    // @formatter:off
		OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
				.withClientRegistrationId(clientRegistration.getRegistrationId())
				.principal(authentication)
				.attribute(ServerHttpExchange.class.getName(), this.request)
				.attribute(MockResponse.class.getName(), this.response)
				.build();
		// @formatter:on
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientManager.authorize(authorizeRequest);
    assertThat(authorizedClient).isNotNull();

    ArgumentCaptor<JwtBearerGrantRequest> grantRequestCaptor = ArgumentCaptor.forClass(JwtBearerGrantRequest.class);
    verify(MOCK_RESPONSE_CLIENT).getTokenResponse(grantRequestCaptor.capture());

    JwtBearerGrantRequest grantRequest = grantRequestCaptor.getValue();
    assertThat(grantRequest.getClientRegistration().getRegistrationId())
            .isEqualTo(clientRegistration.getRegistrationId());
    assertThat(grantRequest.getGrantType()).isEqualTo(AuthorizationGrantType.JWT_BEARER);
    assertThat(grantRequest.getJwt().getSubject()).isEqualTo("user");
  }

  @Test
  public void authorizeWhenTokenExchangeAccessTokenResponseClientBeanThenUsed() {
    this.spring.register(CustomAccessTokenResponseClientsConfig.class).autowire();
    testTokenExchangeGrant();
  }

  @Test
  public void authorizeWhenTokenExchangeAuthorizedClientProviderBeanThenUsed() {
    this.spring.register(CustomAuthorizedClientProvidersConfig.class).autowire();
    testTokenExchangeGrant();
  }

  private void testTokenExchangeGrant() {
    OAuth2AccessTokenResponse accessTokenResponse = TestOAuth2AccessTokenResponses.accessTokenResponse().build();
    given(MOCK_RESPONSE_CLIENT.getTokenResponse(any(TokenExchangeGrantRequest.class)))
            .willReturn(accessTokenResponse);

    JwtAuthenticationToken authentication = new JwtAuthenticationToken(getJwt());
    ClientRegistration clientRegistration = this.clientRegistrationRepository.findByRegistrationId("auth0");
    // @formatter:off
		OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
				.withClientRegistrationId(clientRegistration.getRegistrationId())
				.principal(authentication)
				.attribute(ServerHttpExchange.class.getName(), this.request)
				.attribute(MockResponse.class.getName(), this.response)
				.build();
		// @formatter:on
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientManager.authorize(authorizeRequest);
    assertThat(authorizedClient).isNotNull();

    ArgumentCaptor<TokenExchangeGrantRequest> grantRequestCaptor = ArgumentCaptor
            .forClass(TokenExchangeGrantRequest.class);
    verify(MOCK_RESPONSE_CLIENT).getTokenResponse(grantRequestCaptor.capture());

    TokenExchangeGrantRequest grantRequest = grantRequestCaptor.getValue();
    assertThat(grantRequest.getClientRegistration().getRegistrationId())
            .isEqualTo(clientRegistration.getRegistrationId());
    assertThat(grantRequest.getGrantType()).isEqualTo(AuthorizationGrantType.TOKEN_EXCHANGE);
    assertThat(grantRequest.getSubjectToken()).isEqualTo(authentication.getToken());
  }

  private static OAuth2AccessToken getExpiredAccessToken() {
    Instant expiresAt = Instant.now().minusSeconds(60);
    Instant issuedAt = expiresAt.minus(Duration.ofDays(1));
    return new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "scopes", issuedAt, expiresAt,
            new HashSet<>(Arrays.asList("read", "write")));
  }

  private static Jwt getJwt() {
    Instant issuedAt = Instant.now();
    return new Jwt("token", issuedAt, issuedAt.plusSeconds(300),
            Collections.singletonMap(JoseHeaderNames.ALG, "RS256"),
            Collections.singletonMap(JwtClaimNames.SUB, "user"));
  }

  @Configuration
  @EnableWebSecurity
  static class MinimalOAuth2ClientConfig extends OAuth2ClientBaseConfig {

  }

  @Configuration
  @EnableWebSecurity
  static class CustomAccessTokenResponseClientsConfig extends OAuth2ClientBaseConfig {

    @Bean
    OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> authorizationCodeTokenResponseClient() {
      return new MockAccessTokenResponseClient<>();
    }

    @Bean
    OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest> refreshTokenTokenResponseClient() {
      return new MockAccessTokenResponseClient<>();
    }

    @Bean
    OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> clientCredentialsTokenResponseClient() {
      return new MockAccessTokenResponseClient<>();
    }

    @Bean
    OAuth2AccessTokenResponseClient<JwtBearerGrantRequest> jwtBearerTokenResponseClient() {
      return new MockAccessTokenResponseClient<>();
    }

    @Bean
    OAuth2AccessTokenResponseClient<TokenExchangeGrantRequest> tokenExchangeTokenResponseClient() {
      return new MockAccessTokenResponseClient<>();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomAuthorizedClientProvidersConfig extends OAuth2ClientBaseConfig {

    @Bean
    AuthorizationCodeOAuth2AuthorizedClientProvider authorizationCodeProvider() {
      return spy(new AuthorizationCodeOAuth2AuthorizedClientProvider());
    }

    @Bean
    RefreshTokenOAuth2AuthorizedClientProvider refreshTokenProvider() {
      RefreshTokenOAuth2AuthorizedClientProvider authorizedClientProvider = new RefreshTokenOAuth2AuthorizedClientProvider();
      authorizedClientProvider.setAccessTokenResponseClient(new MockAccessTokenResponseClient<>());
      return authorizedClientProvider;
    }

    @Bean
    ClientCredentialsOAuth2AuthorizedClientProvider clientCredentialsProvider() {
      ClientCredentialsOAuth2AuthorizedClientProvider authorizedClientProvider = new ClientCredentialsOAuth2AuthorizedClientProvider();
      authorizedClientProvider.setAccessTokenResponseClient(new MockAccessTokenResponseClient<>());
      return authorizedClientProvider;
    }

    @Bean
    JwtBearerOAuth2AuthorizedClientProvider jwtBearerAuthorizedClientProvider() {
      JwtBearerOAuth2AuthorizedClientProvider authorizedClientProvider = new JwtBearerOAuth2AuthorizedClientProvider();
      authorizedClientProvider.setAccessTokenResponseClient(new MockAccessTokenResponseClient<>());
      return authorizedClientProvider;
    }

    @Bean
    TokenExchangeOAuth2AuthorizedClientProvider tokenExchangeAuthorizedClientProvider() {
      TokenExchangeOAuth2AuthorizedClientProvider authorizedClientProvider = new TokenExchangeOAuth2AuthorizedClientProvider();
      authorizedClientProvider.setAccessTokenResponseClient(new MockAccessTokenResponseClient<>());
      return authorizedClientProvider;
    }

  }

  abstract static class OAuth2ClientBaseConfig {

    @Bean
    ClientRegistrationRepository clientRegistrationRepository() {
      // @formatter:off
			return new InMemoryClientRegistrationRepository(
					CommonOAuth2Provider.GOOGLE.getBuilder("google")
							.clientId("google-client-id")
							.clientSecret("google-client-secret")
							.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
							.build(),
					CommonOAuth2Provider.GITHUB.getBuilder("github")
							.clientId("github-client-id")
							.clientSecret("github-client-secret")
							.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
							.build(),
					CommonOAuth2Provider.OKTA.getBuilder("okta")
							.clientId("okta-client-id")
							.clientSecret("okta-client-secret")
							.authorizationGrantType(AuthorizationGrantType.JWT_BEARER)
							.build(),
					ClientRegistration.withRegistrationId("auth0")
							.clientName("Auth0")
							.clientId("auth0-client-id")
							.clientSecret("auth0-client-secret")
							.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
							.authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE)
							.scope("user.read", "user.write")
							.build());
			// @formatter:on
    }

    @Bean
    OAuth2AuthorizedClientRepository authorizedClientRepository() {
      return mock(OAuth2AuthorizedClientRepository.class);
    }

  }

  private static class MockAccessTokenResponseClient<T extends AbstractOAuth2AuthorizationGrantRequest>
          implements OAuth2AccessTokenResponseClient<T> {

    @Override
    public OAuth2AccessTokenResponse getTokenResponse(T authorizationGrantRequest) {
      return MOCK_RESPONSE_CLIENT.getTokenResponse(authorizationGrantRequest);
    }

  }

}
