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

package infra.security.config.annotation.web.configurers.saml2;

import org.instancio.internal.util.ReflectionUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Marshaller;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.Response;
import org.w3c.dom.Element;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;

import infra.beans.factory.annotation.Autowired;
import infra.context.ConfigurableApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.http.MediaType;
import infra.http.uri.UriComponents;
import infra.http.uri.UriComponentsBuilder;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.AuthenticationProvider;
import infra.security.authentication.AuthenticationServiceException;
import infra.security.config.Customizer;
import infra.security.config.annotation.SecurityContextChangedListenerConfig;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.config.web.PathPatternRequestMatcherBuilderFactoryBean;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.core.context.SecurityContextChangedListener;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.saml2.core.OpenSamlInitializationService;
import infra.security.saml2.core.Saml2ErrorCodes;
import infra.security.saml2.core.Saml2Utils;
import infra.security.saml2.core.TestSaml2X509Credentials;
import infra.security.saml2.provider.service.authentication.AbstractSaml2AuthenticationRequest;
import infra.security.saml2.provider.service.authentication.OpenSaml5AuthenticationProvider;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticatedPrincipal;
import infra.security.saml2.provider.service.authentication.Saml2Authentication;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticationException;
import infra.security.saml2.provider.service.authentication.Saml2AuthenticationToken;
import infra.security.saml2.provider.service.authentication.TestOpenSamlObjects;
import infra.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import infra.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import infra.security.saml2.provider.service.web.DefaultRelyingPartyRegistrationResolver;
import infra.security.saml2.provider.service.web.RelyingPartyRegistrationResolver;
import infra.security.saml2.provider.service.web.Saml2AuthenticationRequestRepository;
import infra.security.saml2.provider.service.web.Saml2AuthenticationTokenConverter;
import infra.security.saml2.provider.service.web.authentication.OpenSaml5AuthenticationRequestResolver;
import infra.security.saml2.provider.service.web.authentication.Saml2AuthenticationRequestResolver;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.TestMockHttpRequests;
import infra.security.web.authentication.AuthenticationConverter;
import infra.security.web.authentication.AuthenticationFailureHandler;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.test.util.ReflectionTestUtils;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockSession;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.config.annotation.SecurityContextChangedListenerArgumentMatchers.setAuthentication;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.startsWith;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * Tests for different Java configuration for {@link Saml2LoginConfigurer}
 */
@ExtendWith(InfraTestContextExtension.class)
public class Saml2LoginConfigurerTests {

  static {
    OpenSamlInitializationService.initialize();
  }

  private static final RelyingPartyRegistration registration = TestRelyingPartyRegistrations.noCredentials()
          .signingX509Credentials((c) -> c.add(TestSaml2X509Credentials.assertingPartySigningCredential()))
          .assertingPartyMetadata((party) -> party
                  .verificationX509Credentials((c) -> c.add(TestSaml2X509Credentials.relyingPartyVerifyingCredential())))
          .build();

  private static String SIGNED_RESPONSE;

  private static final AuthenticationConverter AUTHENTICATION_CONVERTER = mock(AuthenticationConverter.class);

  @Autowired
  private ConfigurableApplicationContext context;

  @Autowired
  private FilterChainProxy infraSecurityFilterChain;

  @Autowired
  private RelyingPartyRegistrationRepository repository;

  @Autowired
  SecurityContextRepository securityContextRepository;

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired(required = false)
  MockMvc mvc;

  private MockRequest request;

  private MockResponse response;

  private MockFilterChain filterChain;

  @BeforeAll
  static void createResponse() throws Exception {
    String destination = registration.getAssertionConsumerServiceLocation();
    String assertingPartyEntityId = registration.getAssertingPartyMetadata().getEntityId();
    String relyingPartyEntityId = registration.getEntityId();
    Response response = TestOpenSamlObjects.response(destination, assertingPartyEntityId);
    Assertion assertion = TestOpenSamlObjects.assertion("test@saml.user", assertingPartyEntityId,
            relyingPartyEntityId, destination);
    response.getAssertions().add(assertion);
    Response signed = TestOpenSamlObjects.signed(response,
            registration.getSigningX509Credentials().iterator().next(), relyingPartyEntityId);
    Marshaller marshaller = XMLObjectProviderRegistrySupport.getMarshallerFactory().getMarshaller(signed);
    Element element = marshaller.marshall(signed);
    Class<?> clazz = ReflectionUtils.loadClass("net.shibboleth.utilities.java.support.xml.SerializeSupport");
    if (clazz == null) {
      clazz = ReflectionUtils.loadClass("net.shibboleth.shared.xml.SerializeSupport");
    }
    String serialized = ReflectionTestUtils.invokeMethod(clazz, "nodeToString", element);
    SIGNED_RESPONSE = Saml2Utils.samlEncode(serialized.getBytes(StandardCharsets.UTF_8));
  }

  @BeforeEach
  public void setup() {
    this.request = TestMockHttpRequests.post("/login/saml2/sso/test-rp").build();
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
  public void saml2LoginWhenDefaultsThenSaml2AuthenticatedPrincipal() throws Exception {
    this.infra.register(Saml2LoginConfig.class, ResourceController.class).autowire();
    // @formatter:off
		MockSession session = (MockSession) this.mvc
				.perform(post("/login/saml2/sso/registration-id")
				.param("SAMLResponse", SIGNED_RESPONSE))
				.andExpect(redirectedUrl("/")).andReturn().getRequest().getSession(false);
		this.mvc.perform(get("/").session(session))
				.andExpect(content().string("test@saml.user"));
		// @formatter:on
  }

  @Test
  public void saml2LoginWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    this.infra
            .register(Saml2LoginConfig.class, SecurityContextChangedListenerConfig.class, ResourceController.class)
            .autowire();
    // @formatter:off
		MockSession session = (MockSession) this.mvc
				.perform(post("/login/saml2/sso/registration-id")
						.param("SAMLResponse", SIGNED_RESPONSE))
				.andExpect(redirectedUrl("/")).andReturn().getRequest().getSession(false);
		this.mvc.perform(get("/").session(session))
				.andExpect(content().string("test@saml.user"));
		// @formatter:on
    SecurityContextHolderStrategy strategy = this.infra.getContext().getBean(SecurityContextHolderStrategy.class);
    verify(strategy, atLeastOnce()).getContext();
    SecurityContextChangedListener listener = this.infra.getContext()
            .getBean(SecurityContextChangedListener.class);
    verify(listener, times(2)).securityContextChanged(setAuthentication(Saml2Authentication.class));
  }

  @Test
  void authenticationRequestAndResponseMatchWithinApplication() throws Exception {
    this.infra.register(Saml2LoginConfigWithCustomAuthenticationManager.class).autowire();
    MockServerHttpExchange login = TestMockHttpRequests.get("/app/saml2/authenticate")
            .param("registrationId", "registration-id").buildContext("/app");
    this.infraSecurityFilterChain.doFilter(login, new MockFilterChain());
    assertThat(login.getResponse().getRedirectedUrl()).contains("SAMLRequest");
    MockServerHttpExchange callback = TestMockHttpRequests.post("/app/login/saml2/sso/registration-id")
            .param("SAMLResponse", SIGNED_RESPONSE).buildContext("/app");
    this.infraSecurityFilterChain.doFilter(callback, new MockFilterChain());
    assertThat(callback.getResponse().getRedirectedUrl()).isEqualTo("/app/");
    assertThat(this.securityContextRepository.loadContext(callback).getAuthentication()).isInstanceOf(Saml2Authentication.class);
  }

  @Test
  public void saml2LoginWhenConfiguringAuthenticationManagerThenTheManagerIsUsed() throws Exception {
    // setup application context
    this.infra.register(Saml2LoginConfigWithCustomAuthenticationManager.class).autowire();
    performSaml2Login("ROLE_AUTH_MANAGER");
  }

  @Test
  public void saml2LoginWhenDefaultAndSamlAuthenticationManagerThenSamlManagerIsUsed() throws Exception {
    this.infra.register(Saml2LoginConfigWithDefaultAndCustomAuthenticationManager.class).autowire();
    performSaml2Login("ROLE_AUTH_MANAGER");
  }

  // gh-19128
  @Test
  public void saml2LoginWhenBuilderBeanWithBasePathThenAuthenticateUriIgnoresBasePath() throws Exception {
    this.infra.register(Saml2LoginBuilderBeanConfig.class).autowire();
    MvcResult result = this.mvc.perform(get("/saml2/authenticate/registration-id")).andReturn();
    assertThat(result.getResponse().getRedirectedUrl()).contains("SAMLRequest");
  }

  @Test
  public void authenticationRequestWhenAuthenticationRequestResolverBeanThenUses() throws Exception {
    this.infra.register(CustomAuthenticationRequestResolverBean.class).autowire();
    MvcResult result = this.mvc.perform(get("/saml2/authenticate/registration-id")).andReturn();
    UriComponents components = UriComponentsBuilder.forURIString(result.getResponse().getRedirectedUrl()).build();
    String samlRequest = components.getQueryParams().getFirst("SAMLRequest");
    String decoded = URLDecoder.decode(samlRequest, "UTF-8");
    String inflated = Saml2Utils.samlInflate(Saml2Utils.samlDecode(decoded));
    assertThat(inflated).contains("ForceAuthn=\"true\"");
  }

  @Test
  public void authenticationRequestWhenAuthenticationRequestResolverDslThenUses() throws Exception {
    this.infra.register(CustomAuthenticationRequestResolverDsl.class).autowire();
    MvcResult result = this.mvc.perform(get("/saml2/authenticate/registration-id")).andReturn();
    UriComponents components = UriComponentsBuilder.forURIString(result.getResponse().getRedirectedUrl()).build();
    String samlRequest = components.getQueryParams().getFirst("SAMLRequest");
    String decoded = URLDecoder.decode(samlRequest, "UTF-8");
    String inflated = Saml2Utils.samlInflate(Saml2Utils.samlDecode(decoded));
    assertThat(inflated).contains("ForceAuthn=\"true\"");
  }

  @Test
  public void authenticateWhenCustomAuthenticationConverterThenUses() throws Exception {
    this.infra.register(CustomAuthenticationConverter.class).autowire();
    RelyingPartyRegistration relyingPartyRegistration = this.repository.findByRegistrationId("registration-id");
    String response = new String(Saml2Utils.samlDecode(SIGNED_RESPONSE));
    given(CustomAuthenticationConverter.authenticationConverter.convert(any(ServerHttpExchange.class)))
            .willReturn(new Saml2AuthenticationToken(relyingPartyRegistration, response));
    // @formatter:off
		MockHttpRequestBuilder request = post("/login/saml2/sso/" + relyingPartyRegistration.getRegistrationId())
				.param("SAMLResponse", SIGNED_RESPONSE);
		// @formatter:on
    this.mvc.perform(request).andExpect(redirectedUrl("/"));
    verify(CustomAuthenticationConverter.authenticationConverter).convert(any(ServerHttpExchange.class));
  }

  @Test
  public void authenticateWhenCustomAuthenticationConverterBeanThenUses() throws Exception {
    this.infra.register(CustomAuthenticationConverterBean.class).autowire();
    Saml2AuthenticationTokenConverter authenticationConverter = this.infra.getContext()
            .getBean(Saml2AuthenticationTokenConverter.class);
    RelyingPartyRegistration relyingPartyRegistration = this.repository.findByRegistrationId("registration-id");
    String response = new String(Saml2Utils.samlDecode(SIGNED_RESPONSE));
    given(authenticationConverter.convert(any(ServerHttpExchange.class)))
            .willReturn(new Saml2AuthenticationToken(relyingPartyRegistration, response));
    // @formatter:off
		MockHttpRequestBuilder request = post("/login/saml2/sso/" + relyingPartyRegistration.getRegistrationId())
				.param("SAMLResponse", SIGNED_RESPONSE);
		// @formatter:on
    this.mvc.perform(request).andExpect(redirectedUrl("/"));
    verify(authenticationConverter).convert(any(ServerHttpExchange.class));
  }

  @Test
  public void authenticateWithInvalidDeflatedSAMLResponseThenFailureHandlerUses() throws Exception {
    this.infra.register(CustomAuthenticationFailureHandler.class).autowire();
    byte[] invalidDeflated = "invalid".getBytes();
    String encoded = Saml2Utils.samlEncode(invalidDeflated);
    MockHttpRequestBuilder request = get("/login/saml2/sso/registration-id").queryParam("SAMLResponse",
            encoded);
    this.mvc.perform(request);
    ArgumentCaptor<Saml2AuthenticationException> captor = ArgumentCaptor
            .forClass(Saml2AuthenticationException.class);
    verify(CustomAuthenticationFailureHandler.authenticationFailureHandler)
            .onAuthenticationFailure(any(ServerHttpExchange.class), captor.capture());
    Saml2AuthenticationException exception = captor.getValue();
    assertThat(exception.getSaml2Error().getErrorCode()).isEqualTo(Saml2ErrorCodes.INVALID_RESPONSE);
    assertThat(exception.getSaml2Error().getDescription()).isEqualTo("Unable to inflate string");
    assertThat(exception).hasRootCauseInstanceOf(IOException.class);
  }

  @Test
  public void authenticationRequestWhenCustomAuthnRequestRepositoryThenUses() throws Exception {
    this.infra.register(CustomAuthenticationRequestRepository.class).autowire();
    MockHttpRequestBuilder request = get("/saml2/authenticate/registration-id");
    this.mvc.perform(request).andExpect(status().isFound());
    Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> repository = this.infra.getContext()
            .getBean(Saml2AuthenticationRequestRepository.class);
    verify(repository).saveAuthenticationRequest(any(AbstractSaml2AuthenticationRequest.class),
            any(ServerHttpExchange.class));
  }

  @Test
  public void authenticateWhenCustomAuthnRequestRepositoryThenUses() throws Exception {
    this.infra.register(CustomAuthenticationRequestRepository.class).autowire();
    MockHttpRequestBuilder request = post("/login/saml2/sso/registration-id").param("SAMLResponse",
            SIGNED_RESPONSE);
    Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> repository = this.infra.getContext()
            .getBean(Saml2AuthenticationRequestRepository.class);
    this.mvc.perform(request);
    verify(repository).loadAuthenticationRequest(any(ServerHttpExchange.class));
    verify(repository).removeAuthenticationRequest(any(ServerHttpExchange.class));
  }

  @Test
  public void authenticationRequestWhenCustomAuthenticationRequestUriRepositoryThenUses() throws Exception {
    this.infra.register(CustomAuthenticationRequestUriCustomAuthenticationConverter.class).autowire();
    MockHttpRequestBuilder request = get("/custom/auth/registration-id");
    this.mvc.perform(request).andExpect(status().isFound());
    Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> repository = this.infra.getContext()
            .getBean(Saml2AuthenticationRequestRepository.class);
    verify(repository).saveAuthenticationRequest(any(AbstractSaml2AuthenticationRequest.class),
            any(ServerHttpExchange.class));
  }

  @Test
  public void authenticationRequestWhenCustomAuthenticationRequestPathRepositoryThenUses() throws Exception {
    this.infra.register(CustomAuthenticationRequestUriQuery.class).autowire();
    MockHttpRequestBuilder request = get("/custom/auth/sso");
    this.mvc.perform(request)
            .andExpect(status().isFound())
            .andExpect(redirectedUrl("/custom/auth/sso?entityId=registration-id"));
    request.queryParam("entityId", registration.getRegistrationId());
    MvcResult result = this.mvc.perform(request).andExpect(status().isFound()).andReturn();
    String redirectedUrl = result.getResponse().getRedirectedUrl();
    assertThat(redirectedUrl).startsWith(registration.getAssertingPartyMetadata().getSingleSignOnServiceLocation());
  }

  @Test
  public void saml2LoginWhenLoginProcessingUrlWithoutRegistrationIdAndDefaultAuthenticationConverterThenAutowires()
          throws Exception {
    this.infra.register(CustomLoginProcessingUrlDefaultAuthenticationConverter.class).autowire();
  }

  @Test
  public void authenticateWhenCustomLoginProcessingUrlAndCustomAuthenticationConverterThenAuthenticate()
          throws Exception {
    this.infra.register(CustomLoginProcessingUrlCustomAuthenticationConverter.class).autowire();
    RelyingPartyRegistration relyingPartyRegistration = this.repository.findByRegistrationId("registration-id");
    String response = new String(Saml2Utils.samlDecode(SIGNED_RESPONSE));
    given(AUTHENTICATION_CONVERTER.convert(any(ServerHttpExchange.class)))
            .willReturn(new Saml2AuthenticationToken(relyingPartyRegistration, response));
    // @formatter:off
		MockHttpRequestBuilder request = post("/my/custom/url").param("SAMLResponse", SIGNED_RESPONSE);
		// @formatter:on
    this.mvc.perform(request).andExpect(redirectedUrl("/"));
    verify(AUTHENTICATION_CONVERTER).convert(any(ServerHttpExchange.class));
  }

  @Test
  public void authenticateWhenCustomLoginProcessingUrlAndSaml2AuthenticationTokenConverterBeanThenAuthenticate()
          throws Exception {
    this.infra.register(CustomLoginProcessingUrlSaml2AuthenticationTokenConverterBean.class).autowire();
    Saml2AuthenticationTokenConverter authenticationConverter = this.infra.getContext()
            .getBean(Saml2AuthenticationTokenConverter.class);
    RelyingPartyRegistration relyingPartyRegistration = this.repository.findByRegistrationId("registration-id");
    String response = new String(Saml2Utils.samlDecode(SIGNED_RESPONSE));
    given(authenticationConverter.convert(any(ServerHttpExchange.class)))
            .willReturn(new Saml2AuthenticationToken(relyingPartyRegistration, response));
    // @formatter:off
		MockHttpRequestBuilder request = post("/my/custom/url").param("SAMLResponse", SIGNED_RESPONSE);
		// @formatter:on
    this.mvc.perform(request).andExpect(redirectedUrl("/"));
    verify(authenticationConverter).convert(any(ServerHttpExchange.class));
  }

  // gh-11657
  @Test
  public void getFaviconWhenDefaultConfigurationThenDoesNotSaveAuthnRequest() throws Exception {
    this.infra.register(Saml2LoginConfig.class).autowire();
    this.mvc.perform(get("/favicon.ico").accept(MediaType.TEXT_HTML))
            .andExpect(status().isFound())
            .andExpect(redirectedUrl("/login"));
    this.mvc.perform(get("/").accept(MediaType.TEXT_HTML))
            .andExpect(status().isFound())
            .andExpect(header().string("Location", startsWith("/saml2/authenticate")));
  }

  @Test
  public void saml2LoginWhenCustomAuthenticationProviderThenUses() throws Exception {
    this.infra.register(CustomAuthenticationProviderConfig.class).autowire();
    AuthenticationProvider provider = this.infra.getContext().getBean(AuthenticationProvider.class);
    this.mvc.perform(post("/login/saml2/sso/registration-id").param("SAMLResponse", SIGNED_RESPONSE))
            .andExpect(status().isFound());
    verify(provider).authenticate(any());
  }

  private void performSaml2Login(String expected) throws Exception {
    // setup authentication parameters
    this.request.setRequestURI("/login/saml2/sso/registration-id");
    this.request.setParameter("SAMLResponse",
            Base64.getEncoder().encodeToString("saml2-xml-response-object".getBytes()));
    // perform test
    MockServerHttpExchange context1 = new MockServerHttpExchange(request, response);
    this.infraSecurityFilterChain.doFilter(context1, this.filterChain);
    // assertions
    Authentication authentication = this.securityContextRepository
            .loadContext(context1)
            .getAuthentication();
    assertThat(authentication).as("Expected a valid authentication object.").isNotNull();
    assertThat(authentication.getAuthorities()).hasSize(1);
    assertThat(authentication.getAuthorities()).first()
            .isInstanceOf(SimpleGrantedAuthority.class)
            .hasToString(expected);
  }

  private static AuthenticationManager getAuthenticationManagerMock(String role) {
    return new AuthenticationManager() {
      @Override
      public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        if (!supports(authentication.getClass())) {
          throw new AuthenticationServiceException("not supported");
        }
        return new Saml2Authentication(() -> "auth principal", "saml2 response",
                Collections.singletonList(new SimpleGrantedAuthority(role)));
      }

      public boolean supports(Class<?> authentication) {
        return authentication.isAssignableFrom(Saml2AuthenticationToken.class);
      }
    };
  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  @Import(Saml2LoginConfigBeans.class)
  static class Saml2LoginConfig {

    @Bean
    SecurityFilterChain web(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((authorize) -> authorize.anyRequest().authenticated())
              .saml2Login(Customizer.withDefaults());

      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class Saml2LoginConfigWithCustomAuthenticationManager {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.saml2Login((login) -> login.authenticationManager(getAuthenticationManagerMock("ROLE_AUTH_MANAGER")));
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class Saml2LoginConfigWithDefaultAndCustomAuthenticationManager {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authenticationManager(getAuthenticationManagerMock("DEFAULT_AUTH_MANAGER"))
				.saml2Login((saml) -> saml
					.authenticationManager(getAuthenticationManagerMock("ROLE_AUTH_MANAGER"))
				);
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class CustomAuthenticationFailureHandler {

    static final AuthenticationFailureHandler authenticationFailureHandler = mock(
            AuthenticationFailureHandler.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((authz) -> authz.anyRequest().authenticated())
              .saml2Login((saml2) -> saml2.failureHandler(authenticationFailureHandler));
      return http.build();
    }

  }

  // gh-19128
  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class Saml2LoginBuilderBeanConfig {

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
				.authorizeHttpRequests((authz) -> authz
					.anyRequest().authenticated()
				)
				.saml2Login(Customizer.withDefaults());
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class CustomAuthenticationRequestResolverBean {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authz) -> authz
					.anyRequest().authenticated()
				)
				.saml2Login(Customizer.withDefaults());
			// @formatter:on

      return http.build();
    }

    @Bean
    Saml2AuthenticationRequestResolver authenticationRequestResolver(
            RelyingPartyRegistrationRepository registrations) {
      RelyingPartyRegistrationResolver registrationResolver = new DefaultRelyingPartyRegistrationResolver(
              registrations);
      OpenSaml5AuthenticationRequestResolver delegate = new OpenSaml5AuthenticationRequestResolver(
              registrationResolver);
      delegate.setAuthnRequestCustomizer((parameters) -> parameters.getAuthnRequest().setForceAuthn(true));
      return delegate;
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class CustomAuthenticationRequestResolverDsl {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, RelyingPartyRegistrationRepository registrations)
            throws Exception {
      // @formatter:off
			http
					.authorizeHttpRequests((authz) -> authz
						.anyRequest().authenticated()
					)
					.saml2Login((saml2) -> saml2
						.authenticationRequestResolver(authenticationRequestResolver(registrations))
					);
			// @formatter:on

      return http.build();
    }

    Saml2AuthenticationRequestResolver authenticationRequestResolver(
            RelyingPartyRegistrationRepository registrations) {
      RelyingPartyRegistrationResolver registrationResolver = new DefaultRelyingPartyRegistrationResolver(
              registrations);
      OpenSaml5AuthenticationRequestResolver delegate = new OpenSaml5AuthenticationRequestResolver(
              registrationResolver);
      delegate.setAuthnRequestCustomizer((parameters) -> parameters.getAuthnRequest().setForceAuthn(true));
      return delegate;
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class CustomAuthenticationConverter {

    static final AuthenticationConverter authenticationConverter = mock(AuthenticationConverter.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((authz) -> authz.anyRequest().authenticated())
              .saml2Login((saml2) -> saml2.authenticationConverter(authenticationConverter));
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class CustomAuthenticationConverterBean {

    private final Saml2AuthenticationTokenConverter authenticationConverter = mock(
            Saml2AuthenticationTokenConverter.class);

    @Bean
    SecurityFilterChain app(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((authorize) -> authorize.anyRequest().authenticated())
              .saml2Login(Customizer.withDefaults());
      return http.build();
    }

    @Bean
    Saml2AuthenticationTokenConverter authenticationConverter() {
      return this.authenticationConverter;
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class CustomAuthenticationRequestRepository {

    private final Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> repository = mock(
            Saml2AuthenticationRequestRepository.class);

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((authz) -> authz.anyRequest().authenticated());
      http.saml2Login(withDefaults());
      return http.build();
    }

    @Bean
    Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository() {
      return this.repository;
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class CustomLoginProcessingUrlDefaultAuthenticationConverter {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authz) -> authz.anyRequest().authenticated())
				.saml2Login((saml2) -> saml2.loginProcessingUrl("/my/custom/url"));
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class CustomAuthenticationRequestUriCustomAuthenticationConverter {

    private final Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> repository = mock(
            Saml2AuthenticationRequestRepository.class);

    @Bean
    Saml2AuthenticationRequestRepository<AbstractSaml2AuthenticationRequest> authenticationRequestRepository() {
      return this.repository;
    }

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authz) -> authz.anyRequest().authenticated())
				.saml2Login((saml2) -> saml2.authenticationRequestUri("/custom/auth/{registrationId}"));
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class CustomAuthenticationRequestUriQuery {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.authorizeHttpRequests((authorize) -> authorize.anyRequest().authenticated())
					.saml2Login((saml2) -> saml2.authenticationRequestUriQuery("/custom/auth/sso?entityId={registrationId}"));
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class CustomLoginProcessingUrlCustomAuthenticationConverter {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.authorizeHttpRequests((authz) -> authz.anyRequest().authenticated())
					.saml2Login((saml2) -> saml2
						.loginProcessingUrl("/my/custom/url")
						.authenticationConverter(AUTHENTICATION_CONVERTER)
					);
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(Saml2LoginConfigBeans.class)
  static class CustomLoginProcessingUrlSaml2AuthenticationTokenConverterBean {

    private final Saml2AuthenticationTokenConverter authenticationConverter = mock(
            Saml2AuthenticationTokenConverter.class);

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.authorizeHttpRequests((authz) -> authz.anyRequest().authenticated())
					.saml2Login((saml2) -> saml2.loginProcessingUrl("/my/custom/url"));
			// @formatter:on
      return http.build();
    }

    @Bean
    Saml2AuthenticationTokenConverter authenticationTokenConverter() {
      return this.authenticationConverter;
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  @Import(Saml2LoginConfigBeans.class)
  static class CustomAuthenticationProviderConfig {

    private final AuthenticationProvider provider = spy(new OpenSaml5AuthenticationProvider());

    @Bean
    SecurityFilterChain web(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((authorize) -> authorize.anyRequest().authenticated())
              .saml2Login(Customizer.withDefaults());

      return http.build();
    }

    @Bean
    AuthenticationProvider provider() {
      return this.provider;
    }

  }

  static class Saml2LoginConfigBeans {

    @Bean
    SecurityContextRepository securityContextRepository() {
      return new HttpSessionSecurityContextRepository();
    }

    @Bean
    RelyingPartyRegistrationRepository relyingPartyRegistrationRepository() {
      return spy(new InMemoryRelyingPartyRegistrationRepository(registration));
    }

  }

  @RestController
  static class ResourceController {

    @GetMapping("/")
    String user(@AuthenticationPrincipal Saml2AuthenticatedPrincipal principal) {
      return principal.getName();
    }

  }

}
