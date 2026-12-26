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

import org.apache.http.HttpHeaders;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mockito;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import infra.beans.factory.BeanCreationException;
import infra.beans.factory.NoUniqueBeanDefinitionException;
import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationListener;
import infra.context.ConfigurableApplicationContext;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.event.SmartApplicationListener;
import infra.http.HttpStatus;
import infra.http.MediaType;
import infra.security.authentication.AuthenticationProvider;
import infra.security.authentication.SecurityAssertions;
import infra.security.authentication.event.AuthenticationSuccessEvent;
import infra.security.config.Customizer;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.SecurityContextChangedListenerConfig;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.annotation.web.configurers.oauth2.client.OAuth2LoginConfigurerTests.OAuth2LoginConfigCustomWithPostProcessor.SpyObjectPostProcessor;
import infra.security.config.oauth2.client.CommonOAuth2Provider;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.config.web.PathPatternRequestMatcherBuilderFactoryBean;
import infra.security.context.DelegatingApplicationListener;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.core.authority.mapping.GrantedAuthoritiesMapper;
import infra.security.core.context.SecurityContextChangedListener;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.session.SessionDestroyedEvent;
import infra.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import infra.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import infra.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import infra.security.oauth2.client.oidc.session.OidcSessionRegistry;
import infra.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import infra.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import infra.security.oauth2.client.registration.ClientRegistration;
import infra.security.oauth2.client.registration.ClientRegistrationRepository;
import infra.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import infra.security.oauth2.client.registration.TestClientRegistrations;
import infra.security.oauth2.client.userinfo.OAuth2UserRequest;
import infra.security.oauth2.client.userinfo.OAuth2UserService;
import infra.security.oauth2.client.web.AuthorizationRequestRepository;
import infra.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository;
import infra.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import infra.security.oauth2.client.web.OAuth2AuthorizationRequestResolver;
import infra.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import infra.security.oauth2.core.OAuth2AccessToken;
import infra.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.oidc.IdTokenClaimNames;
import infra.security.oauth2.core.oidc.OidcIdToken;
import infra.security.oauth2.core.oidc.TestOidcIdTokens;
import infra.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import infra.security.oauth2.core.oidc.user.DefaultOidcUser;
import infra.security.oauth2.core.oidc.user.OidcUser;
import infra.security.oauth2.core.oidc.user.OidcUserAuthority;
import infra.security.oauth2.core.oidc.user.TestOidcUsers;
import infra.security.oauth2.core.user.DefaultOAuth2User;
import infra.security.oauth2.core.user.OAuth2User;
import infra.security.oauth2.core.user.OAuth2UserAuthority;
import infra.security.oauth2.jwt.Jwt;
import infra.security.oauth2.jwt.JwtDecoder;
import infra.security.oauth2.jwt.JwtDecoderFactory;
import infra.security.oauth2.jwt.TestJwts;
import infra.security.web.FilterChainProxy;
import infra.security.web.RedirectStrategy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.HttpStatusEntryPoint;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.NullSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.servlet.TestMockHttpServletRequests;
import infra.security.web.session.HttpSessionDestroyedEvent;
import infra.security.web.util.matcher.RequestHeaderRequestMatcher;
import infra.test.util.ReflectionTestUtils;
import infra.test.web.mock.MockMvc;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.config.annotation.SecurityContextChangedListenerArgumentMatchers.setAuthentication;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.authentication;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.web.servlet.TestMockHttpServletRequests.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.then;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link OAuth2LoginConfigurer}.
 *
 * @author Kazuki Shimizu
 * @author Joe Grandja
 */
@ExtendWith(InfraTestContextExtension.class)
public class OAuth2LoginConfigurerTests {

  private static final ClientRegistration GOOGLE_CLIENT_REGISTRATION = CommonOAuth2Provider.GOOGLE
          .getBuilder("google")
          .clientId("clientId")
          .clientSecret("clientSecret")
          .build();

  // @formatter:off
	private static final ClientRegistration GITHUB_CLIENT_REGISTRATION = CommonOAuth2Provider.GITHUB
			.getBuilder("github")
			.clientId("clientId")
			.clientSecret("clientSecret")
			.build();
	// @formatter:on

  // @formatter:off
	private static final ClientRegistration CLIENT_CREDENTIALS_REGISTRATION = TestClientRegistrations.clientCredentials()
			.build();
	// @formatter:on

  private ConfigurableApplicationContext context;

  @Autowired
  private FilterChainProxy infraSecurityFilterChain;

  @Autowired(required = false)
  private AuthorizationRequestRepository<OAuth2AuthorizationRequest> authorizationRequestRepository;

  @Autowired(required = false)
  SecurityContextRepository securityContextRepository;

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired(required = false)
  MockMvc mvc;

  private MockRequest request;

  private MockResponse response;

  private MockFilterChain filterChain;

  @BeforeEach
  public void setup() {
    this.request = TestMockHttpServletRequests.get("/login/oauth2/code/google").build();
    this.response = new MockResponse();
    this.filterChain = new MockFilterChain();
  }

  @AfterEach
  public void cleanup() {
    if (this.context != null) {
      this.context.close();
    }
  }

  @Test
  public void oauth2Login() throws Exception {
    // setup application context
    loadConfig(OAuth2LoginConfig.class);
    // setup authorization request
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest();
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    // setup authentication parameters
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    // perform test
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    // assertions
    Authentication authentication = this.securityContextRepository
            .loadContext(new MockServerHttpExchange(this.request, this.response))
            .getAuthentication();
    SecurityAssertions.assertThat(authentication)
            .hasAuthority("OAUTH2_USER")
            .isInstanceOf(OAuth2UserAuthority.class);
  }

  @Test
  public void requestWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    loadConfig(OAuth2LoginConfig.class, SecurityContextChangedListenerConfig.class);
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest();
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    Authentication authentication = this.securityContextRepository
            .loadContext(new MockServerHttpExchange(this.request, this.response))
            .getAuthentication();
    SecurityAssertions.assertThat(authentication)
            .hasAuthority("OAUTH2_USER")
            .isInstanceOf(OAuth2UserAuthority.class);
    SecurityContextHolderStrategy strategy = this.context.getBean(SecurityContextHolderStrategy.class);
    verify(strategy, atLeastOnce()).getDeferredContext();
    SecurityContextChangedListener listener = this.context.getBean(SecurityContextChangedListener.class);
    verify(listener).securityContextChanged(setAuthentication(OAuth2AuthenticationToken.class));
  }

  @Test
  public void requestWhenOauth2LoginInLambdaThenAuthenticationContainsOauth2UserAuthority() throws Exception {
    loadConfig(OAuth2LoginInLambdaConfig.class);
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest();
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    Authentication authentication = this.securityContextRepository
            .loadContext(new MockServerHttpExchange(this.request, this.response))
            .getAuthentication();
    SecurityAssertions.assertThat(authentication)
            .hasAuthority("OAUTH2_USER")
            .isInstanceOf(OAuth2UserAuthority.class);
  }

  // gh-6009
  @Test
  public void oauth2LoginWhenSuccessThenAuthenticationSuccessEventPublished() throws Exception {
    // setup application context
    loadConfig(OAuth2LoginConfig.class);
    // setup authorization request
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest();
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    // setup authentication parameters
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    // perform test
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    // assertions
    assertThat(OAuth2LoginConfig.EVENTS).isNotEmpty();
    assertThat(OAuth2LoginConfig.EVENTS).hasSize(1);
    assertThat(OAuth2LoginConfig.EVENTS.get(0)).isInstanceOf(AuthenticationSuccessEvent.class);
  }

  @Test
  public void oauth2LoginCustomWithConfigurer() throws Exception {
    // setup application context
    loadConfig(OAuth2LoginConfigCustomWithConfigurer.class);
    // setup authorization request
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest();
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    // setup authentication parameters
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    // perform test
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    // assertions
    Authentication authentication = this.securityContextRepository
            .loadContext(new MockServerHttpExchange(this.request, this.response))
            .getAuthentication();
    SecurityAssertions.assertThat(authentication).hasAuthorities("OAUTH2_USER", "ROLE_OAUTH2_USER");
  }

  @Test
  public void oauth2LoginCustomWithBeanRegistration() throws Exception {
    // setup application context
    loadConfig(OAuth2LoginConfigCustomWithBeanRegistration.class);
    // setup authorization request
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest();
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    // setup authentication parameters
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    // perform test
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    // assertions
    Authentication authentication = this.securityContextRepository
            .loadContext(new MockServerHttpExchange(this.request, this.response))
            .getAuthentication();
    SecurityAssertions.assertThat(authentication).hasAuthorities("OAUTH2_USER", "ROLE_OAUTH2_USER");
  }

  @Test
  public void oauth2LoginCustomWithUserServiceBeanRegistration() throws Exception {
    // setup application context
    loadConfig(OAuth2LoginConfigCustomUserServiceBeanRegistration.class);
    // setup authorization request
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest();
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    // setup authentication parameters
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    // perform test
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    // assertions
    Authentication authentication = this.securityContextRepository
            .loadContext(new MockServerHttpExchange(this.request, this.response))
            .getAuthentication();
    SecurityAssertions.assertThat(authentication).hasAuthorities("OAUTH2_USER", "ROLE_OAUTH2_USER");
  }

  // gh-5488
  @Test
  public void oauth2LoginConfigLoginProcessingUrl() throws Exception {
    // setup application context
    loadConfig(OAuth2LoginConfigLoginProcessingUrl.class);
    // setup authorization request
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest();
    this.request.setRequestURI("/login/oauth2/google");
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    // setup authentication parameters
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    // perform test
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    // assertions
    Authentication authentication = this.securityContextRepository
            .loadContext(new MockServerHttpExchange(this.request, this.response))
            .getAuthentication();
    SecurityAssertions.assertThat(authentication)
            .hasAuthority("OAUTH2_USER")
            .isInstanceOf(OAuth2UserAuthority.class);
  }

  // gh-5521
  @Test
  public void oauth2LoginWithCustomAuthorizationRequestParameters() throws Exception {
    loadConfig(OAuth2LoginConfigCustomAuthorizationRequestResolver.class);
    OAuth2AuthorizationRequestResolver resolver = this.context
            .getBean(OAuth2LoginConfigCustomAuthorizationRequestResolver.class).resolver;
    // @formatter:off
		OAuth2AuthorizationRequest result = OAuth2AuthorizationRequest.authorizationCode()
				.authorizationUri("https://accounts.google.com/authorize")
				.clientId("client-id")
				.state("adsfa")
				.authorizationRequestUri(
						"https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=clientId&scope=openid+profile+email&state=state&redirect_uri=http%3A%2F%2Flocalhost%2Flogin%2Foauth2%2Fcode%2Fgoogle&custom-param1=custom-value1")
				.build();
		// @formatter:on
    given(resolver.resolve(any())).willReturn(result);
    String requestUri = "/oauth2/authorization/google";
    this.request = TestMockHttpServletRequests.get(requestUri).build();
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getRedirectedUrl()).isEqualTo(
            "https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=clientId&scope=openid+profile+email&state=state&redirect_uri=http%3A%2F%2Flocalhost%2Flogin%2Foauth2%2Fcode%2Fgoogle&custom-param1=custom-value1");
  }

  @Test
  public void oauth2LoginWithCustomAuthorizationRequestParametersAndResolverAsBean() throws Exception {
    loadConfig(OAuth2LoginConfigCustomAuthorizationRequestResolverBean.class);
    // @formatter:off
		// @formatter:on
    String requestUri = "/oauth2/authorization/google";
    this.request = TestMockHttpServletRequests.get(requestUri).build();
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getRedirectedUrl()).isEqualTo(
            "https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=clientId&scope=openid+profile+email&state=state&redirect_uri=http%3A%2F%2Flocalhost%2Flogin%2Foauth2%2Fcode%2Fgoogle&custom-param1=custom-value1");
  }

  @Test
  public void requestWhenOauth2LoginWithCustomAuthorizationRequestParametersThenParametersInRedirectedUrl()
          throws Exception {
    loadConfig(OAuth2LoginConfigCustomAuthorizationRequestResolverInLambda.class);
    OAuth2AuthorizationRequestResolver resolver = this.context
            .getBean(OAuth2LoginConfigCustomAuthorizationRequestResolverInLambda.class).resolver;
    // @formatter:off
		OAuth2AuthorizationRequest result = OAuth2AuthorizationRequest.authorizationCode()
				.authorizationUri("https://accounts.google.com/authorize")
				.clientId("client-id")
				.state("adsfa")
				.authorizationRequestUri(
						"https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=clientId&scope=openid+profile+email&state=state&redirect_uri=http%3A%2F%2Flocalhost%2Flogin%2Foauth2%2Fcode%2Fgoogle&custom-param1=custom-value1")
				.build();
		// @formatter:on
    given(resolver.resolve(any())).willReturn(result);
    String requestUri = "/oauth2/authorization/google";
    this.request = TestMockHttpServletRequests.get(requestUri).build();
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getRedirectedUrl()).isEqualTo(
            "https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=clientId&scope=openid+profile+email&state=state&redirect_uri=http%3A%2F%2Flocalhost%2Flogin%2Foauth2%2Fcode%2Fgoogle&custom-param1=custom-value1");
  }

  @Test
  public void oauth2LoginWithAuthorizationRedirectStrategyThenCustomAuthorizationRedirectStrategyUsed()
          throws Exception {
    loadConfig(OAuth2LoginConfigCustomAuthorizationRedirectStrategy.class);
    RedirectStrategy redirectStrategy = this.context
            .getBean(OAuth2LoginConfigCustomAuthorizationRedirectStrategy.class).redirectStrategy;
    String requestUri = "/oauth2/authorization/google";
    this.request = get(requestUri).build();
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    then(redirectStrategy).should().sendRedirect(any(), any());
  }

  @Test
  public void requestWhenOauth2LoginWithCustomAuthorizationRedirectStrategyThenCustomAuthorizationRedirectStrategyUsed()
          throws Exception {
    loadConfig(OAuth2LoginConfigCustomAuthorizationRedirectStrategyInLambda.class);
    RedirectStrategy redirectStrategy = this.context
            .getBean(OAuth2LoginConfigCustomAuthorizationRedirectStrategyInLambda.class).redirectStrategy;
    String requestUri = "/oauth2/authorization/google";
    this.request = get(requestUri).build();
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    then(redirectStrategy).should().sendRedirect(any(), any());
  }

  // gh-19128
  @Test
  public void oauth2LoginWhenBuilderBeanWithBasePathThenLoginProcessingUrlIgnoresBasePath() throws Exception {
    loadConfig(OAuth2LoginBuilderBeanConfig.class);
    String requestUri = "/login/oauth2/code/google";
    this.request = get(requestUri).build();
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", "state123");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getRedirectedUrl()).endsWith("/login?error");
  }

  // gh-5347
  @Test
  public void oauth2LoginWithOneClientConfiguredThenRedirectForAuthorization() throws Exception {
    loadConfig(OAuth2LoginConfig.class);
    String requestUri = "/";
    this.request = get(requestUri).build();
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getRedirectedUrl()).matches("/oauth2/authorization/google");
  }

  // gh-6802
  @Test
  public void oauth2LoginWithOneClientConfiguredAndFormLoginThenRedirectDefaultLoginPage() throws Exception {
    loadConfig(OAuth2LoginConfigFormLogin.class);
    String requestUri = "/";
    this.request = get(requestUri).build();
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getRedirectedUrl()).matches("/login");
  }

  // gh-5347
  @Test
  public void oauth2LoginWithOneClientConfiguredAndRequestFaviconNotAuthenticatedThenRedirectDefaultLoginPage()
          throws Exception {
    loadConfig(OAuth2LoginConfig.class);
    String requestUri = "/favicon.ico";
    this.request = get(requestUri).build();
    this.request.addHeader(HttpHeaders.ACCEPT, new MediaType("image", "*").toString());
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getRedirectedUrl()).matches("/login");
  }

  // gh-5347
  @Test
  public void oauth2LoginWithMultipleClientsConfiguredThenRedirectDefaultLoginPage() throws Exception {
    loadConfig(OAuth2LoginConfigMultipleClients.class);
    String requestUri = "/";
    this.request = get(requestUri).build();
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getRedirectedUrl()).matches("/login");
  }

  // gh-6812
  @Test
  public void oauth2LoginWithOneClientConfiguredAndRequestXHRNotAuthenticatedThenDoesNotRedirectForAuthorization()
          throws Exception {
    loadConfig(OAuth2LoginConfig.class);
    String requestUri = "/";
    this.request = get(requestUri).build();
    this.request.addHeader("X-Requested-With", "XMLHttpRequest");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getRedirectedUrl()).doesNotMatch("http://localhost/oauth2/authorization/google");
  }

  @Test
  public void oauth2LoginWithHttpBasicOneClientConfiguredAndRequestXHRNotAuthenticatedThenUnauthorized()
          throws Exception {
    loadConfig(OAuth2LoginWithHttpBasicConfig.class);
    String requestUri = "/";
    this.request = get(requestUri).build();
    this.request.addHeader("X-Requested-With", "XMLHttpRequest");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getStatus()).isEqualTo(401);
  }

  @Test
  public void oauth2LoginWithXHREntryPointOneClientConfiguredAndRequestXHRNotAuthenticatedThenUnauthorized()
          throws Exception {
    loadConfig(OAuth2LoginWithXHREntryPointConfig.class);
    String requestUri = "/";
    this.request = get(requestUri).build();
    this.request.addHeader("X-Requested-With", "XMLHttpRequest");
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getStatus()).isEqualTo(401);
  }

  // gh-9457
  @Test
  public void oauth2LoginWithOneAuthorizationCodeClientAndOtherClientsConfiguredThenRedirectForAuthorization()
          throws Exception {
    loadConfig(OAuth2LoginConfigAuthorizationCodeClientAndOtherClients.class);
    String requestUri = "/";
    this.request = get(requestUri).build();
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getRedirectedUrl()).matches("/oauth2/authorization/google");
  }

  @Test
  public void oauth2LoginWithCustomLoginPageThenRedirectCustomLoginPage() throws Exception {
    loadConfig(OAuth2LoginConfigCustomLoginPage.class);
    String requestUri = "/";
    this.request = get(requestUri).build();
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getRedirectedUrl()).matches("/custom-login");
  }

  @Test
  public void requestWhenOauth2LoginWithCustomLoginPageInLambdaThenRedirectCustomLoginPage() throws Exception {
    loadConfig(OAuth2LoginConfigCustomLoginPageInLambda.class);
    String requestUri = "/";
    this.request = get(requestUri).build();
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    assertThat(this.response.getRedirectedUrl()).matches("/custom-login");
  }

  @Test
  public void oidcLogin() throws Exception {
    // setup application context
    loadConfig(OAuth2LoginConfig.class, JwtDecoderFactoryConfig.class);
    // setup authorization request
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest("openid");
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    // setup authentication parameters
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    // perform test
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    // assertions
    Authentication authentication = this.securityContextRepository
            .loadContext(new MockServerHttpExchange(this.request, this.response))
            .getAuthentication();
    SecurityAssertions.assertThat(authentication).hasAuthority("OIDC_USER").isInstanceOf(OidcUserAuthority.class);
  }

  @Test
  public void requestWhenOauth2LoginInLambdaAndOidcThenAuthenticationContainsOidcUserAuthority() throws Exception {
    // setup application context
    loadConfig(OAuth2LoginInLambdaConfig.class, JwtDecoderFactoryConfig.class);
    // setup authorization request
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest("openid");
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    // setup authentication parameters
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    // perform test
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    // assertions
    Authentication authentication = this.securityContextRepository
            .loadContext(new MockServerHttpExchange(this.request, this.response))
            .getAuthentication();
    assertThat(authentication.getAuthorities()).hasSize(1);
    SecurityAssertions.assertThat(authentication).hasAuthority("OIDC_USER").isInstanceOf(OidcUserAuthority.class);
  }

  @Test
  public void oidcLoginCustomWithConfigurer() throws Exception {
    // setup application context
    loadConfig(OAuth2LoginConfigCustomWithConfigurer.class, JwtDecoderFactoryConfig.class);
    // setup authorization request
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest("openid");
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    // setup authentication parameters
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    // perform test
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    // assertions
    Authentication authentication = this.securityContextRepository
            .loadContext(new MockServerHttpExchange(this.request, this.response))
            .getAuthentication();
    SecurityAssertions.assertThat(authentication).hasAuthorities("OIDC_USER", "ROLE_OIDC_USER");
  }

  @Test
  public void oidcLoginCustomWithBeanRegistration() throws Exception {
    // setup application context
    loadConfig(OAuth2LoginConfigCustomWithBeanRegistration.class, JwtDecoderFactoryConfig.class);
    // setup authorization request
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest("openid");
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    // setup authentication parameters
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    // perform test
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    // assertions
    Authentication authentication = this.securityContextRepository
            .loadContext(new MockServerHttpExchange(this.request, this.response))
            .getAuthentication();
    SecurityAssertions.assertThat(authentication).hasAuthorities("OIDC_USER", "ROLE_OIDC_USER");
  }

  @Test
  public void oidcLoginCustomWithNoUniqueJwtDecoderFactory() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> loadConfig(OAuth2LoginConfig.class, NoUniqueJwtDecoderFactoryConfig.class))
            .withRootCauseInstanceOf(NoUniqueBeanDefinitionException.class)
            .withMessageContaining("No qualifying bean of type "
                    + "'infra.security.oauth2.jwt.JwtDecoderFactory<infra.security.oauth2.client.registration.ClientRegistration>' "
                    + "available: expected single matching bean but found 2: jwtDecoderFactory1,jwtDecoderFactory2");
  }

  @Test
  public void logoutWhenUsingOidcLogoutHandlerThenRedirects() throws Exception {
    this.spring.register(OAuth2LoginConfigWithOidcLogoutSuccessHandler.class).autowire();
    OAuth2AuthenticationToken token = new OAuth2AuthenticationToken(TestOidcUsers.create(),
            AuthorityUtils.NO_AUTHORITIES, "registration-id");
    this.mvc.perform(post("/logout").with(authentication(token)).with(csrf()))
            .andExpect(redirectedUrl("https://logout?id_token_hint=id-token"));
  }

  @Test
  public void configureWhenOidcSessionRegistryThenUses() {
    this.spring.register(OAuth2LoginWithOidcSessionRegistry.class).autowire();
    OidcSessionRegistry registry = this.spring.getContext().getBean(OidcSessionRegistry.class);
    this.spring.getContext().publishEvent(new HttpSessionDestroyedEvent(this.request.getSession()));
    verify(registry).removeSessionInformation(this.request.getSession().getId());
  }

  // gh-14558
  @Test
  public void oauth2LoginWhenDefaultsThenNoOidcSessionRegistry() {
    this.spring.register(OAuth2LoginConfig.class).autowire();
    DelegatingApplicationListener listener = this.spring.getContext().getBean(DelegatingApplicationListener.class);
    List<SmartApplicationListener> listeners = (List<SmartApplicationListener>) ReflectionTestUtils
            .getField(listener, "listeners");
    assertThat(listeners.stream()
            .filter((l) -> l.supportsEventType(SessionDestroyedEvent.class))
            .collect(Collectors.toList())).isEmpty();
  }

  @Test
  public void oidcLoginWhenOAuth2ClientBeansConfiguredThenNotShared() throws Exception {
    this.spring.register(OAuth2LoginConfigWithOAuth2Client.class, JwtDecoderFactoryConfig.class).autowire();
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest("openid");
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    Authentication authentication = this.securityContextRepository
            .loadContext(new MockServerHttpExchange(this.request, this.response))
            .getAuthentication();
    SecurityAssertions.assertThat(authentication).hasAuthority("OIDC_USER").isInstanceOf(OidcUserAuthority.class);
    // Ensure shared objects set for OAuth2 Client are not used
    ClientRegistrationRepository clientRegistrationRepository = this.spring.getContext()
            .getBean(ClientRegistrationRepository.class);
    OAuth2AuthorizedClientRepository authorizedClientRepository = this.spring.getContext()
            .getBean(OAuth2AuthorizedClientRepository.class);
    verifyNoInteractions(clientRegistrationRepository, authorizedClientRepository);
  }

  // gh-17175
  @Test
  public void oauth2LoginWhenAuthenticationProviderPostProcessorThenUses() throws Exception {
    loadConfig(OAuth2LoginConfigCustomWithPostProcessor.class);
    // setup authorization request
    OAuth2AuthorizationRequest authorizationRequest = createOAuth2AuthorizationRequest();
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    // setup authentication parameters
    this.request.setParameter("code", "code123");
    this.request.setParameter("state", authorizationRequest.getState());
    // perform test
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.filterChain);
    // assertions
    verify(this.context.getBean(SpyObjectPostProcessor.class).spy).authenticate(any());
  }

  // gh-16623
  @Test
  public void oauth2LoginWithCustomSecurityContextRepository() {
    assertThatNoException().isThrownBy(() -> loadConfig(OAuth2LoginConfigSecurityContextRepository.class));
  }

  private void loadConfig(Class<?>... configs) {
    AnnotationConfigApplicationContext applicationContext = new AnnotationConfigApplicationContext();
    applicationContext.register(configs);
    applicationContext.refresh();
    applicationContext.getAutowireCapableBeanFactory().autowireBean(this);
    this.context = applicationContext;
  }

  private OAuth2AuthorizationRequest createOAuth2AuthorizationRequest(String... scopes) {
    return this.createOAuth2AuthorizationRequest(GOOGLE_CLIENT_REGISTRATION, scopes);
  }

  private OAuth2AuthorizationRequest createOAuth2AuthorizationRequest(ClientRegistration registration, String... scopes) {
    return OAuth2AuthorizationRequest.authorizationCode()
            .authorizationUri(registration.getProviderDetails().getAuthorizationUri())
            .clientId(registration.getClientId())
            .state("state123")
            .redirectUri("http://localhost")
            .attributes(Collections.singletonMap(OAuth2ParameterNames.REGISTRATION_ID,
                    registration.getRegistrationId()))
            .scope(scopes)
            .build();
  }

  private static OAuth2AccessTokenResponseClient<OAuth2AuthorizationCodeGrantRequest> createOauth2AccessTokenResponseClient() {
    return (request) -> {
      Map<String, Object> additionalParameters = new HashMap<>();
      if (request.getAuthorizationExchange().getAuthorizationRequest().getScopes().contains("openid")) {
        additionalParameters.put(OidcParameterNames.ID_TOKEN, "token123");
      }
      return OAuth2AccessTokenResponse.withToken("accessToken123")
              .tokenType(OAuth2AccessToken.TokenType.BEARER)
              .additionalParameters(additionalParameters)
              .build();
    };
  }

  private static OAuth2UserService<OAuth2UserRequest, OAuth2User> createOauth2UserService() {
    Map<String, Object> userAttributes = Collections.singletonMap("name", "spring");
    return (request) -> new DefaultOAuth2User(Collections.singleton(new OAuth2UserAuthority(userAttributes)),
            userAttributes, "name");
  }

  private static OAuth2UserService<OidcUserRequest, OidcUser> createOidcUserService() {
    OidcIdToken idToken = TestOidcIdTokens.idToken().build();
    return (request) -> new DefaultOidcUser(Collections.singleton(new OidcUserAuthority(idToken)), idToken);
  }

  private static GrantedAuthoritiesMapper createGrantedAuthoritiesMapper() {
    return (authorities) -> {
      boolean isOidc = OidcUserAuthority.class.isInstance(authorities.iterator().next());
      List<GrantedAuthority> mappedAuthorities = new ArrayList<>(authorities);
      mappedAuthorities.add(new SimpleGrantedAuthority(isOidc ? "ROLE_OIDC_USER" : "ROLE_OAUTH2_USER"));
      return mappedAuthorities;
    };
  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfig extends CommonSecurityFilterChainConfig
          implements ApplicationListener<AuthenticationSuccessEvent> {

    static List<AuthenticationSuccessEvent> EVENTS = new ArrayList<>();

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(
						new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION)));
			// @formatter:on
      return super.configureFilterChain(http);
    }

    @Override
    public void onApplicationEvent(AuthenticationSuccessEvent event) {
      EVENTS.add(event);
    }

  }

  // gh-19128
  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginBuilderBeanConfig extends CommonSecurityFilterChainConfig {

    @Bean
    PathPatternRequestMatcherBuilderFactoryBean requestMatcherBuilder() {
      PathPatternRequestMatcherBuilderFactoryBean bean = new PathPatternRequestMatcherBuilderFactoryBean();
      bean.setBasePath("/spring");
      return bean;
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(
						new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION)));
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigFormLogin extends CommonSecurityFilterChainConfig {

    private final InMemoryClientRegistrationRepository clientRegistrationRepository = new InMemoryClientRegistrationRepository(
            GOOGLE_CLIENT_REGISTRATION);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(this.clientRegistrationRepository))
				.formLogin(withDefaults());
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginInLambdaConfig extends CommonLambdaSecurityFilterChainConfig
          implements ApplicationListener<AuthenticationSuccessEvent> {

    static List<AuthenticationSuccessEvent> EVENTS = new ArrayList<>();

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((oauth2) -> oauth2
						.clientRegistrationRepository(
							new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION))
				);
			// @formatter:on
      return super.configureFilterChain(http);
    }

    @Override
    public void onApplicationEvent(AuthenticationSuccessEvent event) {
      EVENTS.add(event);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigCustomWithConfigurer extends CommonSecurityFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(
						new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION))
					.userInfoEndpoint((info) -> info
						.userAuthoritiesMapper(createGrantedAuthoritiesMapper())));
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigCustomWithBeanRegistration extends CommonSecurityFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login(withDefaults());
			// @formatter:on
      return super.configureFilterChain(http);
    }

    @Bean
    ClientRegistrationRepository clientRegistrationRepository() {
      return new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION);
    }

    @Bean
    GrantedAuthoritiesMapper grantedAuthoritiesMapper() {
      return createGrantedAuthoritiesMapper();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigCustomUserServiceBeanRegistration {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.securityContext((context) -> context
					.securityContextRepository(securityContextRepository()))
				.oauth2Login((login) -> login
					.tokenEndpoint((token) -> token
						.accessTokenResponseClient(createOauth2AccessTokenResponseClient())));
			return http.build();
			// @formatter:on
    }

    @Bean
    ClientRegistrationRepository clientRegistrationRepository() {
      return new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION);
    }

    @Bean
    GrantedAuthoritiesMapper grantedAuthoritiesMapper() {
      return createGrantedAuthoritiesMapper();
    }

    @Bean
    SecurityContextRepository securityContextRepository() {
      return new HttpSessionSecurityContextRepository();
    }

    @Bean
    HttpSessionOAuth2AuthorizationRequestRepository oauth2AuthorizationRequestRepository() {
      return new HttpSessionOAuth2AuthorizationRequestRepository();
    }

    @Bean
    OAuth2UserService<OAuth2UserRequest, OAuth2User> oauth2UserService() {
      return createOauth2UserService();
    }

    @Bean
    OAuth2UserService<OidcUserRequest, OidcUser> oidcUserService() {
      return createOidcUserService();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigLoginProcessingUrl extends CommonSecurityFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(
						new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION))
					.loginProcessingUrl("/login/oauth2/*"));
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigSecurityContextRepository extends CommonSecurityFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(
							new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION))
					.securityContextRepository(new NullSecurityContextRepository()));
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigCustomAuthorizationRequestResolver extends CommonSecurityFilterChainConfig {

    private ClientRegistrationRepository clientRegistrationRepository = new InMemoryClientRegistrationRepository(
            GOOGLE_CLIENT_REGISTRATION);

    OAuth2AuthorizationRequestResolver resolver = mock(OAuth2AuthorizationRequestResolver.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(this.clientRegistrationRepository)
					.authorizationEndpoint((authorize) -> authorize
						.authorizationRequestResolver(this.resolver)));
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigCustomAuthorizationRequestResolverBean extends CommonSecurityFilterChainConfig {

    private ClientRegistrationRepository clientRegistrationRepository = new InMemoryClientRegistrationRepository(
            GOOGLE_CLIENT_REGISTRATION);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(this.clientRegistrationRepository)
					.authorizationEndpoint(Customizer.withDefaults()));
			// @formatter:on
      return super.configureFilterChain(http);
    }

    @Bean
    OAuth2AuthorizationRequestResolver resolver() {
      OAuth2AuthorizationRequestResolver resolver = mock(OAuth2AuthorizationRequestResolver.class);
      // @formatter:off
			OAuth2AuthorizationRequest result = OAuth2AuthorizationRequest.authorizationCode()
					.authorizationUri("https://accounts.google.com/authorize")
					.clientId("client-id")
					.state("adsfa")
					.authorizationRequestUri(
							"https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id=clientId&scope=openid+profile+email&state=state&redirect_uri=http%3A%2F%2Flocalhost%2Flogin%2Foauth2%2Fcode%2Fgoogle&custom-param1=custom-value1")
					.build();
			given(resolver.resolve(any())).willReturn(result);
			// @formatter:on
      return resolver;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigCustomAuthorizationRequestResolverInLambda
          extends CommonLambdaSecurityFilterChainConfig {

    private ClientRegistrationRepository clientRegistrationRepository = new InMemoryClientRegistrationRepository(
            GOOGLE_CLIENT_REGISTRATION);

    OAuth2AuthorizationRequestResolver resolver = mock(OAuth2AuthorizationRequestResolver.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((oauth2) -> oauth2
						.clientRegistrationRepository(this.clientRegistrationRepository)
						.authorizationEndpoint((authorizationEndpoint) -> authorizationEndpoint
								.authorizationRequestResolver(this.resolver)
						)
				);
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigCustomAuthorizationRedirectStrategy extends CommonSecurityFilterChainConfig {

    private final ClientRegistrationRepository clientRegistrationRepository = new InMemoryClientRegistrationRepository(
            GOOGLE_CLIENT_REGISTRATION);

    RedirectStrategy redirectStrategy = mock(RedirectStrategy.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((oauth2) -> oauth2
						.clientRegistrationRepository(this.clientRegistrationRepository)
						.authorizationEndpoint((authorizationEndpoint) -> authorizationEndpoint
								.authorizationRedirectStrategy(this.redirectStrategy)
						)
				);
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @EnableWebSecurity
  static class OAuth2LoginConfigCustomAuthorizationRedirectStrategyInLambda
          extends CommonLambdaSecurityFilterChainConfig {

    private final ClientRegistrationRepository clientRegistrationRepository = new InMemoryClientRegistrationRepository(
            GOOGLE_CLIENT_REGISTRATION);

    RedirectStrategy redirectStrategy = mock(RedirectStrategy.class);

    @Bean
    SecurityFilterChain configureFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.oauth2Login((oauth2) -> oauth2
									.clientRegistrationRepository(this.clientRegistrationRepository)
									.authorizationEndpoint((authorizationEndpoint) -> authorizationEndpoint
													.authorizationRedirectStrategy(this.redirectStrategy)
									)
					);
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigMultipleClients extends CommonSecurityFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(
						new InMemoryClientRegistrationRepository(
							GOOGLE_CLIENT_REGISTRATION, GITHUB_CLIENT_REGISTRATION)));
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigAuthorizationCodeClientAndOtherClients extends CommonSecurityFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(
						new InMemoryClientRegistrationRepository(
							GOOGLE_CLIENT_REGISTRATION, CLIENT_CREDENTIALS_REGISTRATION)));
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigCustomLoginPage extends CommonSecurityFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(
						new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION))
					.loginPage("/custom-login"));
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigCustomLoginPageInLambda extends CommonLambdaSecurityFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((oauth2) -> oauth2
							.clientRegistrationRepository(
									new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION))
							.loginPage("/custom-login")
				);
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigWithOidcLogoutSuccessHandler extends CommonSecurityFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.logout((logout) -> logout
					.logoutSuccessHandler(oidcLogoutSuccessHandler()));
			// @formatter:on
      return super.configureFilterChain(http);
    }

    @Bean
    OidcClientInitiatedLogoutSuccessHandler oidcLogoutSuccessHandler() {
      return new OidcClientInitiatedLogoutSuccessHandler(clientRegistrationRepository());
    }

    @Bean
    ClientRegistrationRepository clientRegistrationRepository() {
      Map<String, Object> providerMetadata = Collections.singletonMap("end_session_endpoint", "https://logout");
      return new InMemoryClientRegistrationRepository(TestClientRegistrations.clientRegistration()
              .providerConfigurationMetadata(providerMetadata)
              .build());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginWithHttpBasicConfig extends CommonSecurityFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(
						new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION)))
				.httpBasic(withDefaults());
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginWithOidcSessionRegistry {

    private final OidcSessionRegistry registry = mock(OidcSessionRegistry.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((oauth2) -> oauth2
					.clientRegistrationRepository(
							new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION))
					.oidcSessionRegistry(this.registry)
				);
			// @formatter:on
      return http.build();
    }

    @Bean
    OidcSessionRegistry oidcSessionRegistry() {
      return this.registry;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginWithXHREntryPointConfig extends CommonSecurityFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((login) -> login
					.clientRegistrationRepository(
						new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION)))
				.exceptionHandling((handling) -> handling
					.defaultAuthenticationEntryPointFor(
						new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED),
						new RequestHeaderRequestMatcher("X-Requested-With", "XMLHttpRequest")));
			// @formatter:on
      return super.configureFilterChain(http);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigWithOAuth2Client extends CommonLambdaSecurityFilterChainConfig {

    private final ClientRegistrationRepository clientRegistrationRepository = mock(
            ClientRegistrationRepository.class);

    private final OAuth2AuthorizedClientRepository authorizedClientRepository = mock(
            OAuth2AuthorizedClientRepository.class);

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((oauth2Login) -> oauth2Login
					.clientRegistrationRepository(
						new InMemoryClientRegistrationRepository(GOOGLE_CLIENT_REGISTRATION))
					.authorizedClientRepository(new HttpSessionOAuth2AuthorizedClientRepository())
				)
				.oauth2Client((oauth2Client) -> oauth2Client
					.clientRegistrationRepository(this.clientRegistrationRepository)
					.authorizedClientRepository(this.authorizedClientRepository)
				);
			// @formatter:on
      return super.configureFilterChain(http);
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

  @Configuration
  @EnableWebSecurity
  static class OAuth2LoginConfigCustomWithPostProcessor {

    private final ClientRegistrationRepository clientRegistrationRepository = new InMemoryClientRegistrationRepository(
            GOOGLE_CLIENT_REGISTRATION);

    private final ObjectPostProcessor<AuthenticationProvider> postProcessor = new SpyObjectPostProcessor();

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.oauth2Login((oauth2Login) -> oauth2Login
					.clientRegistrationRepository(this.clientRegistrationRepository)
					.withObjectPostProcessor(this.postProcessor)
				);
			// @formatter:on
      return http.build();
    }

    @Bean
    ObjectPostProcessor<AuthenticationProvider> mockPostProcessor() {
      return this.postProcessor;
    }

    @Bean
    HttpSessionOAuth2AuthorizationRequestRepository oauth2AuthorizationRequestRepository() {
      return new HttpSessionOAuth2AuthorizationRequestRepository();
    }

    static class SpyObjectPostProcessor implements ObjectPostProcessor<AuthenticationProvider> {

      AuthenticationProvider spy;

      @Override
      public <O extends AuthenticationProvider> O postProcess(O object) {
        O spy = Mockito.spy(object);
        this.spy = spy;
        return spy;
      }

    }

  }

  private abstract static class CommonSecurityFilterChainConfig {

    SecurityFilterChain configureFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.securityContext((context) -> context
					.securityContextRepository(securityContextRepository()))
				.oauth2Login((login) -> login
					.tokenEndpoint((token) -> token
						.accessTokenResponseClient(createOauth2AccessTokenResponseClient()))
					.userInfoEndpoint((info) -> info
						.userService(createOauth2UserService())
						.oidcUserService(createOidcUserService())));
			// @formatter:on
      return http.build();
    }

    @Bean
    SecurityContextRepository securityContextRepository() {
      return new HttpSessionSecurityContextRepository();
    }

    @Bean
    HttpSessionOAuth2AuthorizationRequestRepository oauth2AuthorizationRequestRepository() {
      return new HttpSessionOAuth2AuthorizationRequestRepository();
    }

  }

  private abstract static class CommonLambdaSecurityFilterChainConfig {

    SecurityFilterChain configureFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
				)
				.securityContext((securityContext) -> securityContext
						.securityContextRepository(securityContextRepository())
				)
				.oauth2Login((oauth2) -> oauth2
						.tokenEndpoint((tokenEndpoint) -> tokenEndpoint
								.accessTokenResponseClient(createOauth2AccessTokenResponseClient())
						)
						.userInfoEndpoint((userInfoEndpoint) -> userInfoEndpoint
								.userService(createOauth2UserService())
								.oidcUserService(createOidcUserService())
						)
				);
			// @formatter:on
      return http.build();
    }

    @Bean
    SecurityContextRepository securityContextRepository() {
      return new HttpSessionSecurityContextRepository();
    }

    @Bean
    HttpSessionOAuth2AuthorizationRequestRepository oauth2AuthorizationRequestRepository() {
      return new HttpSessionOAuth2AuthorizationRequestRepository();
    }

  }

  @Configuration
  static class JwtDecoderFactoryConfig {

    @Bean
    JwtDecoderFactory<ClientRegistration> jwtDecoderFactory() {
      return (clientRegistration) -> getJwtDecoder();
    }

    private static JwtDecoder getJwtDecoder() {
      Map<String, Object> claims = new HashMap<>();
      claims.put(IdTokenClaimNames.SUB, "sub123");
      claims.put(IdTokenClaimNames.ISS, "http://localhost/iss");
      claims.put(IdTokenClaimNames.AUD, Arrays.asList("clientId", "a", "u", "d"));
      claims.put(IdTokenClaimNames.AZP, "clientId");
      Jwt jwt = TestJwts.jwt().claims((c) -> c.putAll(claims)).build();
      JwtDecoder jwtDecoder = mock(JwtDecoder.class);
      given(jwtDecoder.decode(any())).willReturn(jwt);
      return jwtDecoder;
    }

  }

  @Configuration
  static class NoUniqueJwtDecoderFactoryConfig {

    @Bean
    JwtDecoderFactory<ClientRegistration> jwtDecoderFactory1() {
      return (clientRegistration) -> JwtDecoderFactoryConfig.getJwtDecoder();
    }

    @Bean
    JwtDecoderFactory<ClientRegistration> jwtDecoderFactory2() {
      return (clientRegistration) -> JwtDecoderFactoryConfig.getJwtDecoder();
    }

  }

}
