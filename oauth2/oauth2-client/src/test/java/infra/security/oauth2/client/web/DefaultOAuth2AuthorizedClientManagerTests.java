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

package infra.security.oauth2.client.web;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.Map;
import java.util.function.Function;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.oauth2.client.ClientAuthorizationException;
import infra.security.oauth2.client.OAuth2AuthorizationContext;
import infra.security.oauth2.client.OAuth2AuthorizationFailureHandler;
import infra.security.oauth2.client.OAuth2AuthorizationSuccessHandler;
import infra.security.oauth2.client.OAuth2AuthorizeRequest;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.OAuth2AuthorizedClientProvider;
import infra.security.oauth2.client.RemoveAuthorizedClientOAuth2AuthorizationFailureHandler;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.registration.TestClientRegistrations;
import infra.security.oauth2.core.OAuth2Error;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.TestOAuth2AccessTokens;
import infra.security.oauth2.core.TestOAuth2RefreshTokens;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link DefaultOAuth2AuthorizedClientManager}.
 *
 * @author Joe Grandja
 */
public class DefaultOAuth2AuthorizedClientManagerTests {

  private ClientRegistrationRepository clientRegistrationRepository;

  private OAuth2AuthorizedClientRepository authorizedClientRepository;

  private OAuth2AuthorizedClientProvider authorizedClientProvider;

  private Function contextAttributesMapper;

  private OAuth2AuthorizationSuccessHandler authorizationSuccessHandler;

  private OAuth2AuthorizationFailureHandler authorizationFailureHandler;

  private DefaultOAuth2AuthorizedClientManager authorizedClientManager;

  private ClientRegistration clientRegistration;

  private Authentication principal;

  private OAuth2AuthorizedClient authorizedClient;

  private MockRequest request;

  private MockResponse response;

  private MockServerHttpExchange context;

  private ArgumentCaptor<OAuth2AuthorizationContext> authorizationContextCaptor;

  @SuppressWarnings("unchecked")
  @BeforeEach
  public void setup() {
    this.clientRegistrationRepository = mock(ClientRegistrationRepository.class);
    this.authorizedClientRepository = mock(OAuth2AuthorizedClientRepository.class);
    this.authorizedClientProvider = mock(OAuth2AuthorizedClientProvider.class);
    this.contextAttributesMapper = mock(Function.class);
    this.authorizationSuccessHandler = spy(new OAuth2AuthorizationSuccessHandler() {
      @Override
      public void onAuthorizationSuccess(OAuth2AuthorizedClient authorizedClient, Authentication principal,
              Map<String, Object> attributes) {
        DefaultOAuth2AuthorizedClientManagerTests.this.authorizedClientRepository.saveAuthorizedClient(
                authorizedClient, principal,
                (ServerHttpExchange) attributes.get(ServerHttpExchange.class.getName()));
      }
    });
    this.authorizationFailureHandler = spy(
            new RemoveAuthorizedClientOAuth2AuthorizationFailureHandler((clientRegistrationId, principal,
                    attributes) -> this.authorizedClientRepository.removeAuthorizedClient(clientRegistrationId,
                    principal, (ServerHttpExchange) attributes.get(ServerHttpExchange.class.getName()))));
    this.authorizedClientManager = new DefaultOAuth2AuthorizedClientManager(this.clientRegistrationRepository,
            this.authorizedClientRepository);
    this.authorizedClientManager.setAuthorizedClientProvider(this.authorizedClientProvider);
    this.authorizedClientManager.setContextAttributesMapper(this.contextAttributesMapper);
    this.authorizedClientManager.setAuthorizationSuccessHandler(this.authorizationSuccessHandler);
    this.authorizedClientManager.setAuthorizationFailureHandler(this.authorizationFailureHandler);
    this.clientRegistration = TestClientRegistrations.clientRegistration().build();
    this.principal = new TestingAuthenticationToken("principal", "password");
    this.authorizedClient = new OAuth2AuthorizedClient(this.clientRegistration, this.principal.getName(),
            TestOAuth2AccessTokens.scopes("read", "write"), TestOAuth2RefreshTokens.refreshToken());
    this.request = new MockRequest();
    this.response = new MockResponse();
    context = new MockServerHttpExchange(request, response);
    this.authorizationContextCaptor = ArgumentCaptor.forClass(OAuth2AuthorizationContext.class);
  }

  @Test
  public void constructorWhenClientRegistrationRepositoryIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new DefaultOAuth2AuthorizedClientManager(null, this.authorizedClientRepository))
            .withMessage("clientRegistrationRepository is required");
  }

  @Test
  public void constructorWhenOAuth2AuthorizedClientRepositoryIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> new DefaultOAuth2AuthorizedClientManager(this.clientRegistrationRepository, null))
            .withMessage("authorizedClientRepository is required");
  }

  @Test
  public void setAuthorizedClientProviderWhenNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.authorizedClientManager.setAuthorizedClientProvider(null))
            .withMessage("authorizedClientProvider is required");
  }

  @Test
  public void setContextAttributesMapperWhenNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.authorizedClientManager.setContextAttributesMapper(null))
            .withMessage("contextAttributesMapper is required");
  }

  @Test
  public void setAuthorizationSuccessHandlerWhenNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.authorizedClientManager.setAuthorizationSuccessHandler(null))
            .withMessage("authorizationSuccessHandler is required");
  }

  @Test
  public void setAuthorizationFailureHandlerWhenNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.authorizedClientManager.setAuthorizationFailureHandler(null))
            .withMessage("authorizationFailureHandler is required");
  }

  @Test
  public void authorizeWhenRequestIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.authorizedClientManager.authorize(null))
            .withMessage("authorizeRequest is required");
  }

  @Test
  public void authorizeWhenHttpServletRequestIsNullThenThrowIllegalArgumentException() {
    OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
            .withClientRegistrationId(this.clientRegistration.getRegistrationId())
            .principal(this.principal)
            .build();
    assertThatIllegalArgumentException().isThrownBy(() -> this.authorizedClientManager.authorize(authorizeRequest))
            .withMessage("context is required");
  }

  @Test
  public void authorizeWhenMockResponseIsNullThenThrowIllegalArgumentException() {
    OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
            .withClientRegistrationId(this.clientRegistration.getRegistrationId())
            .principal(this.principal)
            .attribute(ServerHttpExchange.class.getName(), this.context)
            .build();
    assertThatIllegalArgumentException().isThrownBy(() -> this.authorizedClientManager.authorize(authorizeRequest))
            .withMessage("Could not find ClientRegistration with id 'registration-id'");
  }

  @Test
  public void authorizeWhenClientRegistrationNotFoundThenThrowIllegalArgumentException() {
    // @formatter:off
		OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
				.withClientRegistrationId("invalid-registration-id")
				.principal(this.principal)
				.attributes((attrs) -> {
					attrs.put(ServerHttpExchange.class.getName(), this.context);
					attrs.put(MockRequest.class.getName(), this.request);
					attrs.put(MockResponse.class.getName(), this.response);
				})
				.build();
		// @formatter:on
    assertThatIllegalArgumentException().isThrownBy(() -> this.authorizedClientManager.authorize(authorizeRequest))
            .withMessage("Could not find ClientRegistration with id 'invalid-registration-id'");
  }

  @SuppressWarnings("unchecked")
  @Test
  public void authorizeWhenNotAuthorizedAndUnsupportedProviderThenNotAuthorized() {
    given(this.clientRegistrationRepository.findByRegistrationId(eq(this.clientRegistration.getRegistrationId())))
            .willReturn(this.clientRegistration);
    // @formatter:off
		OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
				.withClientRegistrationId(this.clientRegistration.getRegistrationId())
				.principal(this.principal)
				.attributes((attrs) -> {
          attrs.put(ServerHttpExchange.class.getName(), this.context);
          attrs.put(MockRequest.class.getName(), this.request);
          attrs.put(MockResponse.class.getName(), this.response);
				})
				.build();
		// @formatter:on
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientManager.authorize(authorizeRequest);
    verify(this.authorizedClientProvider).authorize(this.authorizationContextCaptor.capture());
    verify(this.contextAttributesMapper).apply(eq(authorizeRequest));
    OAuth2AuthorizationContext authorizationContext = this.authorizationContextCaptor.getValue();
    assertThat(authorizationContext.getClientRegistration()).isEqualTo(this.clientRegistration);
    assertThat(authorizationContext.getAuthorizedClient()).isNull();
    assertThat(authorizationContext.getPrincipal()).isEqualTo(this.principal);
    assertThat(authorizedClient).isNull();
    verifyNoInteractions(this.authorizationSuccessHandler);
    verify(this.authorizedClientRepository, never()).saveAuthorizedClient(any(), any(), any());
  }

  @SuppressWarnings("unchecked")
  @Test
  public void authorizeWhenNotAuthorizedAndSupportedProviderThenAuthorized() {
    given(this.clientRegistrationRepository.findByRegistrationId(eq(this.clientRegistration.getRegistrationId())))
            .willReturn(this.clientRegistration);
    given(this.authorizedClientProvider.authorize(any(OAuth2AuthorizationContext.class)))
            .willReturn(this.authorizedClient);
    // @formatter:off
		OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
				.withClientRegistrationId(this.clientRegistration.getRegistrationId())
				.principal(this.principal)
				.attributes((attrs) -> {
          attrs.put(ServerHttpExchange.class.getName(), this.context);
          attrs.put(MockRequest.class.getName(), this.request);
          attrs.put(MockResponse.class.getName(), this.response);
				})
				.build();
		// @formatter:on
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientManager.authorize(authorizeRequest);
    verify(this.authorizedClientProvider).authorize(this.authorizationContextCaptor.capture());
    verify(this.contextAttributesMapper).apply(eq(authorizeRequest));
    OAuth2AuthorizationContext authorizationContext = this.authorizationContextCaptor.getValue();
    assertThat(authorizationContext.getClientRegistration()).isEqualTo(this.clientRegistration);
    assertThat(authorizationContext.getAuthorizedClient()).isNull();
    assertThat(authorizationContext.getPrincipal()).isEqualTo(this.principal);
    assertThat(authorizedClient).isSameAs(this.authorizedClient);
    verify(this.authorizationSuccessHandler).onAuthorizationSuccess(eq(this.authorizedClient), eq(this.principal),
            any());
    verify(this.authorizedClientRepository).saveAuthorizedClient(eq(this.authorizedClient), eq(this.principal), eq(this.context));
  }

  @SuppressWarnings("unchecked")
  @Test
  public void authorizeWhenAuthorizedAndSupportedProviderThenReauthorized() {
    given(this.clientRegistrationRepository.findByRegistrationId(eq(this.clientRegistration.getRegistrationId())))
            .willReturn(this.clientRegistration);
    given(this.authorizedClientRepository.loadAuthorizedClient(eq(this.clientRegistration.getRegistrationId()),
            eq(this.principal), eq(this.context)))
            .willReturn(this.authorizedClient);
    OAuth2AuthorizedClient reauthorizedClient = new OAuth2AuthorizedClient(this.clientRegistration,
            this.principal.getName(), TestOAuth2AccessTokens.noScopes(), TestOAuth2RefreshTokens.refreshToken());
    given(this.authorizedClientProvider.authorize(any(OAuth2AuthorizationContext.class)))
            .willReturn(reauthorizedClient);
    // @formatter:off
		OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
				.withClientRegistrationId(this.clientRegistration.getRegistrationId())
				.principal(this.principal)
				.attributes((attrs) -> {
          attrs.put(ServerHttpExchange.class.getName(), this.context);
          attrs.put(MockRequest.class.getName(), this.request);
          attrs.put(MockResponse.class.getName(), this.response);
				})
				.build();
		// @formatter:on
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientManager.authorize(authorizeRequest);
    verify(this.authorizedClientProvider).authorize(this.authorizationContextCaptor.capture());
    verify(this.contextAttributesMapper).apply(any());
    OAuth2AuthorizationContext authorizationContext = this.authorizationContextCaptor.getValue();
    assertThat(authorizationContext.getClientRegistration()).isEqualTo(this.clientRegistration);
    assertThat(authorizationContext.getAuthorizedClient()).isSameAs(this.authorizedClient);
    assertThat(authorizationContext.getPrincipal()).isEqualTo(this.principal);
    assertThat(authorizedClient).isSameAs(reauthorizedClient);
    verify(this.authorizationSuccessHandler).onAuthorizationSuccess(eq(reauthorizedClient), eq(this.principal),
            any());
    verify(this.authorizedClientRepository).saveAuthorizedClient(eq(reauthorizedClient), eq(this.principal), eq(this.context));
  }

  @SuppressWarnings("unchecked")
  @Test
  public void reauthorizeWhenUnsupportedProviderThenNotReauthorized() {
    // @formatter:off
		OAuth2AuthorizeRequest reauthorizeRequest = OAuth2AuthorizeRequest.withAuthorizedClient(this.authorizedClient)
				.principal(this.principal)
				.attributes((attrs) -> {
          attrs.put(ServerHttpExchange.class.getName(), this.context);
          attrs.put(MockRequest.class.getName(), this.request);
          attrs.put(MockResponse.class.getName(), this.response);
				})
				.build();
		// @formatter:on
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientManager.authorize(reauthorizeRequest);
    verify(this.authorizedClientProvider).authorize(this.authorizationContextCaptor.capture());
    verify(this.contextAttributesMapper).apply(eq(reauthorizeRequest));
    OAuth2AuthorizationContext authorizationContext = this.authorizationContextCaptor.getValue();
    assertThat(authorizationContext.getClientRegistration()).isEqualTo(this.clientRegistration);
    assertThat(authorizationContext.getAuthorizedClient()).isSameAs(this.authorizedClient);
    assertThat(authorizationContext.getPrincipal()).isEqualTo(this.principal);
    assertThat(authorizedClient).isSameAs(this.authorizedClient);
    verifyNoInteractions(this.authorizationSuccessHandler);
    verify(this.authorizedClientRepository, never()).saveAuthorizedClient(any(OAuth2AuthorizedClient.class),
            eq(this.principal), eq(this.context));
  }

  @SuppressWarnings("unchecked")
  @Test
  public void reauthorizeWhenSupportedProviderThenReauthorized() {
    OAuth2AuthorizedClient reauthorizedClient = new OAuth2AuthorizedClient(this.clientRegistration,
            this.principal.getName(), TestOAuth2AccessTokens.noScopes(), TestOAuth2RefreshTokens.refreshToken());
    given(this.authorizedClientProvider.authorize(any(OAuth2AuthorizationContext.class)))
            .willReturn(reauthorizedClient);
    // @formatter:off
		OAuth2AuthorizeRequest reauthorizeRequest = OAuth2AuthorizeRequest.withAuthorizedClient(this.authorizedClient)
				.principal(this.principal)
				.attributes((attrs) -> {
          attrs.put(ServerHttpExchange.class.getName(), this.context);
          attrs.put(MockRequest.class.getName(), this.request);
          attrs.put(MockResponse.class.getName(), this.response);
				})
				.build();
		// @formatter:on
    OAuth2AuthorizedClient authorizedClient = this.authorizedClientManager.authorize(reauthorizeRequest);
    verify(this.authorizedClientProvider).authorize(this.authorizationContextCaptor.capture());
    verify(this.contextAttributesMapper).apply(eq(reauthorizeRequest));
    OAuth2AuthorizationContext authorizationContext = this.authorizationContextCaptor.getValue();
    assertThat(authorizationContext.getClientRegistration()).isEqualTo(this.clientRegistration);
    assertThat(authorizationContext.getAuthorizedClient()).isSameAs(this.authorizedClient);
    assertThat(authorizationContext.getPrincipal()).isEqualTo(this.principal);
    assertThat(authorizedClient).isSameAs(reauthorizedClient);
    verify(this.authorizationSuccessHandler).onAuthorizationSuccess(eq(reauthorizedClient), eq(this.principal),
            any());
    verify(this.authorizedClientRepository).saveAuthorizedClient(eq(reauthorizedClient), eq(this.principal),
            eq(this.context));
  }

  @Test
  public void reauthorizeWhenRequestParameterScopeThenMappedToContext() {
    OAuth2AuthorizedClient reauthorizedClient = new OAuth2AuthorizedClient(this.clientRegistration,
            this.principal.getName(), TestOAuth2AccessTokens.noScopes(), TestOAuth2RefreshTokens.refreshToken());
    given(this.authorizedClientProvider.authorize(any(OAuth2AuthorizationContext.class)))
            .willReturn(reauthorizedClient);
    // Override the mock with the default
    this.authorizedClientManager
            .setContextAttributesMapper(new DefaultOAuth2AuthorizedClientManager.DefaultContextAttributesMapper());
    this.request.addParameter(OAuth2ParameterNames.SCOPE, "read write");
    // @formatter:off
		OAuth2AuthorizeRequest reauthorizeRequest = OAuth2AuthorizeRequest.withAuthorizedClient(this.authorizedClient)
				.principal(this.principal)
				.attributes((attrs) -> {
          attrs.put(ServerHttpExchange.class.getName(), this.context);
          attrs.put(MockRequest.class.getName(), this.request);
          attrs.put(MockResponse.class.getName(), this.response);
				})
				.build();
		// @formatter:on
    this.authorizedClientManager.authorize(reauthorizeRequest);
    verify(this.authorizedClientProvider).authorize(this.authorizationContextCaptor.capture());
    OAuth2AuthorizationContext authorizationContext = this.authorizationContextCaptor.getValue();
    String[] requestScopeAttribute = authorizationContext
            .getAttribute(OAuth2AuthorizationContext.REQUEST_SCOPE_ATTRIBUTE_NAME);
    assertThat(requestScopeAttribute).contains("read", "write");
  }

  @Test
  public void reauthorizeWhenErrorCodeMatchThenRemoveAuthorizedClient() {
    ClientAuthorizationException authorizationException = new ClientAuthorizationException(
            new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, null, null),
            this.clientRegistration.getRegistrationId());
    given(this.authorizedClientProvider.authorize(any(OAuth2AuthorizationContext.class)))
            .willThrow(authorizationException);
    // @formatter:off
		OAuth2AuthorizeRequest reauthorizeRequest = OAuth2AuthorizeRequest.withAuthorizedClient(this.authorizedClient)
				.principal(this.principal)
				.attributes((attrs) -> {
					attrs.put(MockRequest.class.getName(), this.request);
					attrs.put(ServerHttpExchange.class.getName(), this.context);
					attrs.put(MockResponse.class.getName(), this.response);
				})
				.build();
		// @formatter:on
    assertThatExceptionOfType(ClientAuthorizationException.class)
            .isThrownBy(() -> this.authorizedClientManager.authorize(reauthorizeRequest))
            .isEqualTo(authorizationException);
    verify(this.authorizationFailureHandler).onAuthorizationFailure(eq(authorizationException), eq(this.principal),
            any());
    verify(this.authorizedClientRepository).removeAuthorizedClient(eq(this.clientRegistration.getRegistrationId()),
            eq(this.principal), eq(this.context));
  }

  @Test
  public void reauthorizeWhenErrorCodeDoesNotMatchThenDoNotRemoveAuthorizedClient() {
    ClientAuthorizationException authorizationException = new ClientAuthorizationException(
            new OAuth2Error("non-matching-error-code", null, null), this.clientRegistration.getRegistrationId());
    given(this.authorizedClientProvider.authorize(any(OAuth2AuthorizationContext.class)))
            .willThrow(authorizationException);
    // @formatter:off
		OAuth2AuthorizeRequest reauthorizeRequest = OAuth2AuthorizeRequest.withAuthorizedClient(this.authorizedClient)
				.principal(this.principal)
				.attributes((attrs) -> {
          attrs.put(ServerHttpExchange.class.getName(), this.context);
          attrs.put(MockRequest.class.getName(), this.request);
          attrs.put(MockResponse.class.getName(), this.response);
				})
				.build();
		// @formatter:on
    assertThatExceptionOfType(ClientAuthorizationException.class)
            .isThrownBy(() -> this.authorizedClientManager.authorize(reauthorizeRequest))
            .isEqualTo(authorizationException);
    verify(this.authorizationFailureHandler).onAuthorizationFailure(eq(authorizationException), eq(this.principal),
            any());
    verifyNoInteractions(this.authorizedClientRepository);
  }

}
