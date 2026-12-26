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

package infra.security.config.annotation.web.configurers.oauth2.client;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.util.HashMap;
import java.util.Map;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.oauth2.client.InMemoryOAuth2AuthorizedClientService;
import infra.security.oauth2.client.OAuth2AuthorizedClient;
import infra.security.oauth2.client.OAuth2AuthorizedClientService;
import infra.security.oauth2.client.annotation.RegisteredOAuth2AuthorizedClient;
import infra.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import infra.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import infra.security.oauth2.client.registration.TestClientRegistrations;
import infra.security.oauth2.client.web.AuthenticatedPrincipalOAuth2AuthorizedClientRepository;
import infra.security.oauth2.client.web.AuthorizationRequestRepository;
import infra.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import infra.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository;
import infra.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import infra.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.web.DefaultRedirectStrategy;
import infra.security.web.RedirectStrategy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.savedrequest.RequestCache;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.authentication;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.user;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link OAuth2ClientConfigurer}.
 *
 * @author Joe Grandja
 * @author Parikshit Dutta
 */
@ExtendWith(InfraTestContextExtension.class)
public class OAuth2ClientConfigurerTests {

  private static ClientRegistrationRepository clientRegistrationRepository;

  private static OAuth2AuthorizedClientService authorizedClientService;

  private static OAuth2AuthorizedClientRepository authorizedClientRepository;

  private static OAuth2AuthorizationRequestResolver authorizationRequestResolver;

  private static RedirectStrategy authorizationRedirectStrategy;

  private static OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> accessTokenResponseClient;

  private static RequestCache requestCache;

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  private MockMvc mockMvc;

  private ClientRegistration registration1;

  @BeforeEach
  public void setup() {
    // @formatter:off
		this.registration1 = TestClientRegistrations.clientRegistration()
				.registrationId("registration-1")
				.clientId("client-1")
				.clientSecret("secret")
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.redirectUri("{baseUrl}/client-1")
				.scope("user")
				.authorizationUri("https://provider.com/oauth2/authorize")
				.tokenUri("https://provider.com/oauth2/token")
				.userInfoUri("https://provider.com/oauth2/user")
				.userNameAttributeName("id")
				.clientName("client-1")
				.build();
		// @formatter:on
    clientRegistrationRepository = new InMemoryClientRegistrationRepository(this.registration1);
    authorizedClientService = new InMemoryOAuth2AuthorizedClientService(clientRegistrationRepository);
    authorizedClientRepository = new AuthenticatedPrincipalOAuth2AuthorizedClientRepository(
            authorizedClientService);
    authorizationRequestResolver = new DefaultOAuth2AuthorizationRequestResolver(clientRegistrationRepository,
            "/oauth2/authorization");
    authorizationRedirectStrategy = new DefaultRedirectStrategy();
    OAuth2AccessTokenResponse accessTokenResponse = OAuth2AccessTokenResponse.withToken("access-token-1234")
            .tokenType(OAuth2AccessToken.TokenType.BEARER)
            .expiresIn(300)
            .build();
    accessTokenResponseClient = mock(OAuth2AccessTokenResponseClient.class);
    given(accessTokenResponseClient.getTokenResponse(any(OAuth2AuthorizationCodeGrantRequest.class)))
            .willReturn(accessTokenResponse);
    requestCache = mock(RequestCache.class);
  }

  @Test
  public void configureWhenAuthorizationCodeRequestThenRedirectForAuthorization() throws Exception {
    this.spring.register(OAuth2ClientConfig.class).autowire();
    // @formatter:off
		MvcResult mvcResult = this.mockMvc.perform(get("/oauth2/authorization/registration-1"))
				.andExpect(status().is3xxRedirection()).andReturn();
		assertThat(mvcResult.getResponse().getRedirectedUrl())
				.matches("https://provider.com/oauth2/authorize\\?" + "response_type=code&client_id=client-1&"
						+ "scope=user&state=.{15,}&" + "redirect_uri=http://localhost/client-1&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
		// @formatter:on
  }

  @Test
  public void configureWhenOauth2ClientInLambdaThenRedirectForAuthorization() throws Exception {
    this.spring.register(OAuth2ClientInLambdaConfig.class).autowire();
    MvcResult mvcResult = this.mockMvc.perform(get("/oauth2/authorization/registration-1"))
            .andExpect(status().is3xxRedirection())
            .andReturn();
    assertThat(mvcResult.getResponse().getRedirectedUrl()).matches("https://provider.com/oauth2/authorize\\?"
            + "response_type=code&client_id=client-1&" + "scope=user&state=.{15,}&"
            + "redirect_uri=http://localhost/client-1&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
  }

  @Test
  public void configureWhenAuthorizationCodeResponseSuccessThenAuthorizedClientSaved() throws Exception {
    this.spring.register(OAuth2ClientConfig.class).autowire();
    // Setup the Authorization Request in the session
    Map<String, Object> attributes = new HashMap<>();
    attributes.put(OAuth2ParameterNames.REGISTRATION_ID, this.registration1.getRegistrationId());
    // @formatter:off
		OAuth2AuthorizationRequest authorizationRequest = OAuth2AuthorizationRequest.authorizationCode()
				.authorizationUri(this.registration1.getProviderDetails().getAuthorizationUri())
				.clientId(this.registration1.getClientId())
				.redirectUri("http://localhost/client-1")
				.state("state")
				.attributes(attributes)
				.build();
		// @formatter:on
    AuthorizationRequestRepository<OAuth2AuthorizationRequest> authorizationRequestRepository = new HttpSessionOAuth2AuthorizationRequestRepository();
    MockRequest request = new MockRequest("GET", "");
    MockResponse response = new MockResponse();
    authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    MockSession session = (MockSession) request.getSession();
    String principalName = "user1";
    TestingAuthenticationToken authentication = new TestingAuthenticationToken(principalName, "password");
    // @formatter:off
		MockHttpRequestBuilder clientRequest = get("/client-1")
				.param(OAuth2ParameterNames.CODE, "code")
				.param(OAuth2ParameterNames.STATE, "state")
				.with(authentication(authentication))
				.session(session);
		this.mockMvc.perform(clientRequest)
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("http://localhost/client-1"));
		// @formatter:on
    OAuth2AuthorizedClient authorizedClient = authorizedClientRepository
            .loadAuthorizedClient(this.registration1.getRegistrationId(), authentication, new MockServerHttpExchange(request));
    assertThat(authorizedClient).isNotNull();
  }

  @Test
  public void configureWhenRequestCacheProvidedAndClientAuthorizationRequiredExceptionThrownThenRequestCacheUsed()
          throws Exception {
    this.spring.register(OAuth2ClientConfig.class).autowire();
    MvcResult mvcResult = this.mockMvc.perform(get("/resource1").with(user("user1")))
            .andExpect(status().is3xxRedirection())
            .andReturn();
    assertThat(mvcResult.getResponse().getRedirectedUrl()).matches("https://provider.com/oauth2/authorize\\?"
            + "response_type=code&client_id=client-1&" + "scope=user&state=.{15,}&"
            + "redirect_uri=http://localhost/client-1&code_challenge=([a-zA-Z0-9\\-\\.\\_\\~]){43}&code_challenge_method=S256");
    verify(requestCache).saveRequest(any(ServerHttpExchange.class));
  }

  @Test
  public void configureWhenRequestCacheProvidedAndClientAuthorizationSucceedsThenRequestCacheUsed() throws Exception {
    this.spring.register(OAuth2ClientConfig.class).autowire();
    // Setup the Authorization Request in the session
    Map<String, Object> attributes = new HashMap<>();
    attributes.put(OAuth2ParameterNames.REGISTRATION_ID, this.registration1.getRegistrationId());
    // @formatter:off
		OAuth2AuthorizationRequest authorizationRequest = OAuth2AuthorizationRequest.authorizationCode()
				.authorizationUri(this.registration1.getProviderDetails().getAuthorizationUri())
				.clientId(this.registration1.getClientId()).redirectUri("http://localhost/client-1")
				.state("state")
				.attributes(attributes)
				.build();
		// @formatter:on
    AuthorizationRequestRepository<OAuth2AuthorizationRequest> authorizationRequestRepository = new HttpSessionOAuth2AuthorizationRequestRepository();
    MockRequest request = new MockRequest("GET", "");
    MockResponse response = new MockResponse();
    authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    MockSession session = (MockSession) request.getSession();
    String principalName = "user1";
    TestingAuthenticationToken authentication = new TestingAuthenticationToken(principalName, "password");
    // @formatter:off
		MockHttpRequestBuilder clientRequest = get("/client-1")
				.param(OAuth2ParameterNames.CODE, "code")
				.param(OAuth2ParameterNames.STATE, "state")
				.with(authentication(authentication))
				.session(session);
		this.mockMvc.perform(clientRequest)
				.andExpect(status().is3xxRedirection())
				.andExpect(redirectedUrl("http://localhost/client-1"));
		// @formatter:on
    verify(requestCache).getRequest(any(ServerHttpExchange.class));
  }

  // gh-5521
  @Test
  public void configureWhenCustomAuthorizationRequestResolverSetThenAuthorizationRequestIncludesCustomParameters()
          throws Exception {
    // Override default resolver
    OAuth2AuthorizationRequestResolver defaultAuthorizationRequestResolver = authorizationRequestResolver;
    authorizationRequestResolver = mock(OAuth2AuthorizationRequestResolver.class);
    given(authorizationRequestResolver.resolve(any()))
            .willAnswer((invocation) -> defaultAuthorizationRequestResolver.resolve(invocation.getArgument(0)));
    this.spring.register(OAuth2ClientConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(get("/oauth2/authorization/registration-1"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		// @formatter:on
    verify(authorizationRequestResolver).resolve(any());
  }

  @Test
  public void configureWhenCustomAuthorizationRedirectStrategySetThenAuthorizationRedirectStrategyUsed()
          throws Exception {
    authorizationRedirectStrategy = mock(RedirectStrategy.class);
    this.spring.register(OAuth2ClientConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(get("/oauth2/authorization/registration-1"))
				.andExpect(status().isOk())
				.andReturn();
		// @formatter:on
    verify(authorizationRedirectStrategy).sendRedirect(any(), any());
  }

  @Test
  public void configureWhenCustomAuthorizationRequestResolverBeanPresentThenAuthorizationRequestResolverUsed()
          throws Exception {
    OAuth2AuthorizationRequestResolver defaultAuthorizationRequestResolver = authorizationRequestResolver;
    authorizationRequestResolver = mock(OAuth2AuthorizationRequestResolver.class);
    given(authorizationRequestResolver.resolve(any()))
            .willAnswer((invocation) -> defaultAuthorizationRequestResolver.resolve(invocation.getArgument(0)));
    this.spring.register(OAuth2ClientInLambdaConfig.class, AuthorizationRequestResolverConfig.class).autowire();
    // @formatter:off
		this.mockMvc.perform(get("/oauth2/authorization/registration-1"))
				.andExpect(status().is3xxRedirection())
				.andReturn();
		// @formatter:on
    verify(authorizationRequestResolver).resolve(any());
  }

  @Test
  public void configureWhenOAuth2LoginBeansConfiguredThenNotShared() throws Exception {
    this.spring.register(OAuth2ClientConfigWithOAuth2Login.class).autowire();
    // Setup the Authorization Request in the session
    Map<String, Object> attributes = new HashMap<>();
    attributes.put(OAuth2ParameterNames.REGISTRATION_ID, this.registration1.getRegistrationId());
    // @formatter:off
		OAuth2AuthorizationRequest authorizationRequest = OAuth2AuthorizationRequest.authorizationCode()
			.authorizationUri(this.registration1.getProviderDetails().getAuthorizationUri())
			.clientId(this.registration1.getClientId())
			.redirectUri("http://localhost/client-1")
			.state("state")
			.attributes(attributes)
			.build();
		// @formatter:on
    AuthorizationRequestRepository<OAuth2AuthorizationRequest> authorizationRequestRepository = new HttpSessionOAuth2AuthorizationRequestRepository();
    MockRequest request = new MockRequest("GET", "");
    MockResponse response = new MockResponse();
    authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    MockSession session = (MockSession) request.getSession();
    String principalName = "user1";
    TestingAuthenticationToken authentication = new TestingAuthenticationToken(principalName, "password");
    // @formatter:off
		MockHttpRequestBuilder clientRequest = get("/client-1")
			.param(OAuth2ParameterNames.CODE, "code")
			.param(OAuth2ParameterNames.STATE, "state")
			.with(authentication(authentication))
			.session(session);
		this.mockMvc.perform(clientRequest)
			.andExpect(status().is3xxRedirection())
			.andExpect(redirectedUrl("http://localhost/client-1"));
		// @formatter:on
    OAuth2AuthorizedClient authorizedClient = authorizedClientRepository
            .loadAuthorizedClient(this.registration1.getRegistrationId(), authentication, new MockServerHttpExchange(request, response));
    assertThat(authorizedClient).isNotNull();
    // Ensure shared objects set for OAuth2 Client are not used
    ClientRegistrationRepository clientRegistrationRepository = this.spring.getContext()
            .getBean(ClientRegistrationRepository.class);
    OAuth2AuthorizedClientRepository authorizedClientRepository = this.spring.getContext()
            .getBean(OAuth2AuthorizedClientRepository.class);
    verifyNoInteractions(clientRegistrationRepository, authorizedClientRepository);
  }

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class OAuth2ClientConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.requestCache((cache) -> cache
					.requestCache(requestCache))
				.oauth2Client((client) -> client
					.authorizationCodeGrant((code) -> code
						.authorizationRequestResolver(authorizationRequestResolver)
						.authorizationRedirectStrategy(authorizationRedirectStrategy)
						.accessTokenResponseClient(accessTokenResponseClient)));
			return http.build();
			// @formatter:on
    }

    @Bean
    ClientRegistrationRepository clientRegistrationRepository() {
      return clientRegistrationRepository;
    }

    @Bean
    OAuth2AuthorizedClientRepository authorizedClientRepository() {
      return authorizedClientRepository;
    }

    @RestController
    class ResourceController {

      @GetMapping("/resource1")
      String resource1(
              @RegisteredOAuth2AuthorizedClient("registration-1") OAuth2AuthorizedClient authorizedClient) {
        return "resource1";
      }

    }

  }

  @EnableWebSecurity
  @Configuration
  @EnableWebMvc
  static class OAuth2ClientInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
				)
				.oauth2Client(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    ClientRegistrationRepository clientRegistrationRepository() {
      return clientRegistrationRepository;
    }

    @Bean
    OAuth2AuthorizedClientRepository authorizedClientRepository() {
      return authorizedClientRepository;
    }

  }

  @Configuration
  static class AuthorizationRequestResolverConfig {

    @Bean
    OAuth2AuthorizationRequestResolver authorizationRequestResolver() {
      return authorizationRequestResolver;
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class OAuth2ClientConfigWithOAuth2Login {

    private final ClientRegistrationRepository clientRegistrationRepository = mock(
            ClientRegistrationRepository.class);

    private final OAuth2AuthorizedClientRepository authorizedClientRepository = mock(
            OAuth2AuthorizedClientRepository.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().authenticated()
				)
				.oauth2Client((oauth2Client) -> oauth2Client
					.clientRegistrationRepository(OAuth2ClientConfigurerTests.clientRegistrationRepository)
					.authorizedClientService(OAuth2ClientConfigurerTests.authorizedClientService)
					.authorizationCodeGrant((authorizationCode) -> authorizationCode
						.authorizationRequestResolver(authorizationRequestResolver)
						.authorizationRedirectStrategy(authorizationRedirectStrategy)
						.accessTokenResponseClient(accessTokenResponseClient)
					)
				)
				.oauth2Login((oauth2Login) -> oauth2Login
					.clientRegistrationRepository(this.clientRegistrationRepository)
					.authorizedClientRepository(this.authorizedClientRepository)
				);
			// @formatter:on
      return http.build();
    }

    @Bean
    ClientRegistrationRepository clientRegistrationRepository() {
      return this.clientRegistrationRepository;
    }

    @Bean
    OAuth2AuthorizedClientRepository authorizedClientRepository() {
      return this.authorizedClientRepository;
    }

  }

}
