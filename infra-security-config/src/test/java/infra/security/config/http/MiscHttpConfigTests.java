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

package infra.security.config.http;

import org.apache.http.HttpStatus;
import org.assertj.core.api.iterable.Extractor;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.stubbing.Answer;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.security.Principal;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.stream.Collectors;

import javax.security.auth.Subject;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.spi.LoginModule;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.Appender;
import infra.beans.factory.BeanCreationException;
import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.parsing.BeanDefinitionParsingException;
import infra.security.BeanNameCollectingPostProcessor;
import infra.security.access.PermissionEvaluator;
import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authentication.jaas.AuthorityGranter;
import infra.security.config.TestDeferredSecurityContext;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.GrantedAuthority;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.security.test.web.servlet.RequestCacheResultMatcher;
import infra.security.web.AuthenticationEntryPoint;
import infra.security.web.FilterChainProxy;
import infra.security.web.access.ExceptionTranslationFilter;
import infra.security.web.access.intercept.AuthorizationFilter;
import infra.security.web.authentication.AnonymousAuthenticationFilter;
import infra.security.web.authentication.UsernamePasswordAuthenticationFilter;
import infra.security.web.authentication.logout.LogoutFilter;
import infra.security.web.authentication.preauth.x509.X509AuthenticationFilter;
import infra.security.web.authentication.preauth.x509.X509TestUtils;
import infra.security.web.authentication.ui.DefaultLoginPageGeneratingFilter;
import infra.security.web.authentication.ui.DefaultLogoutPageGeneratingFilter;
import infra.security.web.authentication.ui.DefaultResourcesFilter;
import infra.security.web.authentication.www.BasicAuthenticationFilter;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.context.request.async.WebAsyncManagerIntegrationFilter;
import infra.security.web.csrf.CsrfFilter;
import infra.security.web.firewall.HttpFirewall;
import infra.security.web.firewall.RequestRejectedException;
import infra.security.web.firewall.RequestRejectedHandler;
import infra.security.web.header.HeaderWriterFilter;
import infra.security.web.savedrequest.RequestCache;
import infra.security.web.savedrequest.RequestCacheAwareFilter;
import infra.security.web.transport.HttpsRedirectFilter;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.test.web.mock.request.MockRequestCustomizer;
import infra.web.Filter;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.RestController;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.user;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.x509;
import static infra.test.web.mock.request.MockMvcRequestBuilders.asyncDispatch;
import static infra.test.web.mock.request.MockMvcRequestBuilders.delete;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.request;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.willAnswer;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * @author Luke Taylor
 * @author Rob Winch
 */
@ExtendWith(InfraTestContextExtension.class)
public class MiscHttpConfigTests {

  private static final String CONFIG_LOCATION_PREFIX = "classpath:infra/security/config/http/MiscHttpConfigTests";

  @Autowired
  MockMvc mvc;

  public final InfraTestContext infra = new InfraTestContext(this);

  @Test
  public void configureWhenUsingMinimalConfigurationThenParses() {
    this.infra.configLocations(xml("MinimalConfiguration")).autowire();
  }

  @Test
  public void configureWhenUsingAutoConfigThenSetsUpCorrectFilterList() {
    this.infra.configLocations(xml("AutoConfig")).autowire();
    assertThatFiltersMatchExpectedAutoConfigList();
  }

  @Test
  public void configureWhenUsingSecurityNoneThenNoFiltersAreSetUp() {
    this.infra.configLocations(xml("NoSecurityForPattern")).autowire();
    assertThat(getFilters("/unprotected")).isEmpty();
  }

  @Test
  public void requestWhenUsingDebugFilterAndPatternIsNotConfigureForSecurityThenRespondsOk() throws Exception {
    this.infra.configLocations(xml("NoSecurityForPattern")).autowire();
    // @formatter:off
		this.mvc.perform(get("/unprotected"))
				.andExpect(status().isNotFound());
		this.mvc.perform(get("/nomatch"))
				.andExpect(status().isNotFound());
		// @formatter:on
  }

  @Test
  public void requestWhenHttpPatternUsesRegexMatchingThenMatchesAccordingly() throws Exception {
    this.infra.configLocations(xml("RegexSecurityPattern")).autowire();
    // @formatter:off
		this.mvc.perform(get("/protected"))
				.andExpect(status().isUnauthorized());
		this.mvc.perform(get("/unprotected"))
				.andExpect(status().isNotFound());
		// @formatter:on
  }

  @Test
  public void requestWhenHttpPatternUsesCiRegexMatchingThenMatchesAccordingly() throws Exception {
    this.infra.configLocations(xml("CiRegexSecurityPattern")).autowire();
    // @formatter:off
		this.mvc.perform(get("/ProTectEd"))
				.andExpect(status().isUnauthorized());
		this.mvc.perform(get("/UnProTectEd"))
				.andExpect(status().isNotFound());
		// @formatter:on
  }

  @Test
  public void requestWhenHttpPatternUsesCustomRequestMatcherThenMatchesAccordingly() throws Exception {
    this.infra.configLocations(xml("CustomRequestMatcher")).autowire();
    // @formatter:off
		this.mvc.perform(get("/protected"))
				.andExpect(status().isUnauthorized());
		this.mvc.perform(get("/unprotected"))
				.andExpect(status().isNotFound());
		// @formatter:on
  }

  /**
   * SEC-1152
   */
  @Test
  public void requestWhenUsingMinimalConfigurationThenHonorsAnonymousEndpoints() throws Exception {
    this.infra.configLocations(xml("AnonymousEndpoints")).autowire();
    // @formatter:off
		this.mvc.perform(get("/protected"))
				.andExpect(status().isUnauthorized());
		this.mvc.perform(get("/unprotected"))
				.andExpect(status().isNotFound());
		// @formatter:on
    assertThat(getFilter(AnonymousAuthenticationFilter.class)).isNotNull();
  }

  @Test
  public void requestWhenAnonymousIsDisabledThenRejectsAnonymousEndpoints() throws Exception {
    this.infra.configLocations(xml("AnonymousDisabled")).autowire();
    // @formatter:off
		this.mvc.perform(get("/protected"))
				.andExpect(status().isUnauthorized());
		this.mvc.perform(get("/unprotected"))
				.andExpect(status().isUnauthorized());
		// @formatter:on
    assertThat(getFilter(AnonymousAuthenticationFilter.class)).isNull();
  }

  @Test
  public void requestWhenAnonymousUsesCustomAttributesThenRespondsWithThoseAttributes() throws Exception {
    this.infra.configLocations(xml("AnonymousCustomAttributes")).autowire();
    // @formatter:off
		this.mvc.perform(get("/protected").with(userCredentials()))
				.andExpect(status().isForbidden());
		this.mvc.perform(get("/protected"))
				.andExpect(status().isOk())
				.andExpect(content().string("josh"));
		this.mvc.perform(get("/customKey"))
				.andExpect(status().isOk())
				.andExpect(content().string(String.valueOf("myCustomKey".hashCode())));
		// @formatter:on
  }

  @Test
  public void requestWhenAnonymousUsesMultipleGrantedAuthoritiesThenRespondsWithThoseAttributes() throws Exception {
    this.infra.configLocations(xml("AnonymousMultipleAuthorities")).autowire();
    // @formatter:off
		this.mvc.perform(get("/protected").with(userCredentials()))
				.andExpect(status().isForbidden());
		this.mvc.perform(get("/protected"))
				.andExpect(status().isOk())
				.andExpect(content().string("josh"));
		this.mvc.perform(get("/customKey"))
				.andExpect(status().isOk())
				.andExpect(content().string(String.valueOf("myCustomKey".hashCode())));
		// @formatter:on
  }

  @Test
  public void requestWhenInterceptUrlMatchesMethodThenSecuresAccordingly() throws Exception {
    this.infra.configLocations(xml("InterceptUrlMethod")).autowire();
    // @formatter:off
		this.mvc.perform(get("/protected").with(userCredentials()))
				.andExpect(status().isOk());
		this.mvc.perform(post("/protected").with(userCredentials()))
				.andExpect(status().isForbidden());
		this.mvc.perform(post("/protected").with(postCredentials()))
				.andExpect(status().isOk());
		this.mvc.perform(delete("/protected").with(postCredentials()))
				.andExpect(status().isForbidden());
		this.mvc.perform(delete("/protected").with(adminCredentials()))
				.andExpect(status().isOk());
		// @formatter:on
  }

  @Test
  public void requestWhenInterceptUrlMatchesMethodAndRequiresHttpsThenSecuresAccordingly() throws Exception {
    this.infra.configLocations(xml("InterceptUrlMethodRequiresHttps")).autowire();
    // @formatter:off
		this.mvc.perform(post("/protected").with(csrf()))
				.andExpect(status().isOk());
		this.mvc.perform(get("/protected").secure(true).with(userCredentials()))
				.andExpect(status().isForbidden());
		this.mvc.perform(get("/protected").secure(true).with(adminCredentials()))
				.andExpect(status().isOk());
		// @formatter:on
  }

  @Test
  public void requestWhenInterceptUrlMatchesAnyPatternAndRequiresHttpsThenSecuresAccordingly() throws Exception {
    this.infra.configLocations(xml("InterceptUrlMethodRequiresHttpsAny")).autowire();
    this.mvc.perform(post("/protected").with(csrf()))
            .andExpect(status().isOk());
    this.mvc.perform(get("/protected").secure(true).with(userCredentials()))
            .andExpect(status().isForbidden());
    this.mvc.perform(get("/protected").secure(true).with(adminCredentials()))
            .andExpect(status().isOk());
  }

  @Test
  public void requestWhenCustomHttpBasicEntryPointRefThenInvokesOnCommence() throws Exception {
    this.infra.configLocations(xml("CustomHttpBasicEntryPointRef")).autowire();
    AuthenticationEntryPoint entryPoint = this.infra.getContext().getBean(AuthenticationEntryPoint.class);
    // @formatter:off
		this.mvc.perform(get("/protected"))
				.andExpect(status().isOk());
		// @formatter:on
    verify(entryPoint).commence(any(ServerHttpExchange.class),
            any(AuthenticationException.class));
  }

  @Test
  public void configureWhenRedirectToHttpsThenFilterAdded() {
    this.infra.configLocations(xml("RedirectToHttpsRequiresHttpsAny")).autowire();
    assertThat(getFilter(HttpsRedirectFilter.class)).isNotNull();
  }

  @Test
  public void getWhenRedirectToHttpsAnyThenRedirects() throws Exception {
    this.infra.configLocations(xml("RedirectToHttpsRequiresHttpsAny")).autowire();
    // @formatter:off
		this.mvc.perform(get("http://localhost"))
				.andExpect(redirectedUrl("https://localhost"));
		// @formatter:on
  }

  @Test
  public void getWhenPortsMappedThenRedirectedAccordingly() throws Exception {
    this.infra.configLocations(xml("PortsMappedInterceptUrlMethodRequiresAny")).autowire();
    // @formatter:off
		this.mvc.perform(get("http://localhost:9080/protected"))
				.andExpect(redirectedUrl("https://localhost:9443/protected"));
		// @formatter:on
  }

  @Test
  public void configureWhenCustomFiltersThenAddedToChainInCorrectOrder() {
    System.setProperty("customFilterRef", "userFilter");
    this.infra.configLocations(xml("CustomFilters")).autowire();
    List<Filter> filters = getFilters("/");
    Class<?> userFilterClass = this.infra.getContext().getBean("userFilter").getClass();
    assertThat(filters).extracting((Extractor<Filter, Class<?>>) (filter) -> filter.getClass())
            .containsSubsequence(userFilterClass, userFilterClass, SecurityContextHolderFilter.class,
                    LogoutFilter.class, userFilterClass);
  }

  @Test
  public void configureWhenTwoFiltersWithSameOrderThenException() {
    assertThatExceptionOfType(BeanDefinitionParsingException.class)
            .isThrownBy(() -> this.infra.configLocations(xml("CollidingFilters")).autowire());
  }

  @Test
  public void configureWhenUsingX509ThenAddsX509FilterCorrectly() {
    this.infra.configLocations(xml("X509")).autowire();
    assertThat(getFilters("/")).extracting((Extractor<Filter, Class<?>>) (filter) -> filter.getClass())
            .containsSubsequence(CsrfFilter.class, X509AuthenticationFilter.class, ExceptionTranslationFilter.class);
  }

  @Test
  public void getWhenUsingX509PrincipalExtractorRef() throws Exception {
    this.infra.configLocations(xml("X509PrincipalExtractorRef")).autowire();
    X509Certificate certificate = X509TestUtils.buildTestCertificate();
    MockRequestCustomizer x509 = x509(certificate);
    // @formatter:off
		this.mvc.perform(get("/protected").with(x509))
				.andExpect(status().isOk());
		// @formatter:on
  }

  @Test
  public void getWhenUsingX509PrincipalExtractorRefAndSubjectPrincipalRegex() throws Exception {
    String xmlResourceName = "X509PrincipalExtractorRefAndSubjectPrincipalRegex";
    // @formatter:off
		assertThatExceptionOfType(BeanDefinitionParsingException.class)
			.isThrownBy(() -> this.infra.configLocations(xml(xmlResourceName)).autowire())
			.withMessage("Configuration problem: The attribute 'principal-extractor-ref' cannot be used together with the 'subject-principal-regex' attribute within <x509>\n" + "Offending resource: class path resource [infra/security/config/http/MiscHttpConfigTests-X509PrincipalExtractorRefAndSubjectPrincipalRegex.xml]");
		// @formatter:on
  }

  @Test
  public void getWhenUsingX509AndPropertyPlaceholderThenSubjectPrincipalRegexIsConfigured() throws Exception {
    System.setProperty("subject_principal_regex", "OU=(.*?)(?:,|$)");
    this.infra.configLocations(xml("X509")).autowire();
    MockRequestCustomizer x509 = x509(
            "classpath:infra/security/config/http/MiscHttpConfigTests-certificate.pem");
    // @formatter:off
		this.mvc.perform(get("/protected").with(x509))
				.andExpect(status().isOk());
		// @formatter:on
  }

  @Test
  public void getWhenUsingX509CustomSecurityContextHolderStrategyThenUses() throws Exception {
    System.setProperty("subject_principal_regex", "OU=(.*?)(?:,|$)");
    this.infra.configLocations(xml("X509WithSecurityContextHolderStrategy")).autowire();
    MockRequestCustomizer x509 = x509(
            "classpath:infra/security/config/http/MiscHttpConfigTests-certificate.pem");
    // @formatter:off
		this.mvc.perform(get("/protected").with(x509))
				.andExpect(status().isOk());
		// @formatter:on
    verify(this.infra.getContext().getBean(SecurityContextHolderStrategy.class), atLeastOnce()).getContext();
  }

  @Test
  public void configureWhenUsingInvalidLogoutSuccessUrlThenThrowsException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.infra.configLocations(xml("InvalidLogoutSuccessUrl")).autowire());
  }

  @Test
  public void logoutWhenSpecifyingCookiesToDeleteThenSetCookieAdded() throws Exception {
    this.infra.configLocations(xml("DeleteCookies")).autowire();
    MvcResult result = this.mvc.perform(post("/logout").with(csrf())).andReturn();
    List<String> values = result.getResponse().getHeaders("Set-Cookie");
    assertThat(values).hasSize(2);
    assertThat(values).extracting((value) -> value.split("=")[0]).contains("JSESSIONID", "mycookie");
  }

  @Test
  public void logoutWhenSpecifyingSuccessHandlerRefThenResponseHandledAccordingly() throws Exception {
    this.infra.configLocations(xml("LogoutSuccessHandlerRef")).autowire();
    // @formatter:off
		this.mvc.perform(post("/logout").with(csrf()))
				.andExpect(redirectedUrl("/logoutSuccessEndpoint"));
		// @formatter:on
  }

  @Test
  public void getWhenUnauthenticatedThenUsesConfiguredRequestCache() throws Exception {
    this.infra.configLocations(xml("RequestCache")).autowire();
    RequestCache requestCache = this.infra.getContext().getBean(RequestCache.class);
    this.mvc.perform(get("/"));
    verify(requestCache).saveRequest(any(ServerHttpExchange.class));
  }

  @Test
  public void getWhenUnauthenticatedThenUsesConfiguredAuthenticationEntryPoint() throws Exception {
    this.infra.configLocations(xml("EntryPoint")).autowire();
    AuthenticationEntryPoint entryPoint = this.infra.getContext().getBean(AuthenticationEntryPoint.class);
    this.mvc.perform(get("/"));
    verify(entryPoint).commence(any(ServerHttpExchange.class),
            any(AuthenticationException.class));
  }

  /**
   * See SEC-750. If the http security post processor causes beans to be instantiated
   * too eagerly, they way miss additional processing. In this method we have a
   * UserDetailsService which is referenced from the namespace and also has a post
   * processor registered which will modify it.
   */
  @Test
  public void configureWhenUsingCustomUserDetailsServiceThenBeanPostProcessorsAreStillApplied() {
    this.infra.configLocations(xml("Sec750")).autowire();
    BeanNameCollectingPostProcessor postProcessor = this.infra.getContext()
            .getBean(BeanNameCollectingPostProcessor.class);
    assertThat(postProcessor.getBeforeInitPostProcessedBeans()).contains("authenticationProvider", "userService");
    assertThat(postProcessor.getAfterInitPostProcessedBeans()).contains("authenticationProvider", "userService");
  }

  /* SEC-934 */
  @Test
  public void getWhenUsingTwoIdenticalInterceptUrlsThenTheSecondTakesPrecedence() throws Exception {
    this.infra.configLocations(xml("Sec934")).autowire();
    // @formatter:off
		this.mvc.perform(get("/protected").with(userCredentials()))
				.andExpect(status().isOk());
		this.mvc.perform(get("/protected").with(adminCredentials()))
				.andExpect(status().isForbidden());
		// @formatter:on
  }

  @Test
  public void getWhenAuthenticatingThenConsultsCustomSecurityContextRepository() throws Exception {
    this.infra.configLocations(xml("SecurityContextRepository")).autowire();
    SecurityContextRepository repository = this.infra.getContext().getBean(SecurityContextRepository.class);
    SecurityContext context = new SecurityContextImpl(new TestingAuthenticationToken("user", "password"));
    given(repository.loadDeferredContext(any(ServerHttpExchange.class)))
            .willReturn(new TestDeferredSecurityContext(context, false));
    // @formatter:off
		MvcResult result = this.mvc.perform(get("/protected").with(userCredentials()))
				.andExpect(status().isOk())
				.andReturn();
		// @formatter:on
    assertThat(result.getRequest().getSession(false)).isNotNull();
  }

  @Test
  public void getWhenExplicitSaveAndRepositoryAndAuthenticatingThenConsultsCustomSecurityContextRepository()
          throws Exception {
    this.infra.configLocations(xml("ExplicitSaveAndExplicitRepository")).autowire();
    SecurityContextRepository repository = this.infra.getContext().getBean(SecurityContextRepository.class);
    SecurityContext context = new SecurityContextImpl(new TestingAuthenticationToken("user", "password"));
    given(repository.loadDeferredContext(any(ServerHttpExchange.class)))
            .willReturn(new TestDeferredSecurityContext(context, false));
    // @formatter:off
		MvcResult result = this.mvc.perform(formLogin())
				.andExpect(status().is3xxRedirection())
				.andReturn();
		// @formatter:on
    verify(repository, atLeastOnce()).saveContext(any(SecurityContext.class), any(ServerHttpExchange.class)
    );
  }

  @Test
  public void getWhenExplicitSaveAndExplicitSaveAndAuthenticatingThenConsultsCustomSecurityContextRepository()
          throws Exception {
    this.infra.configLocations(xml("ExplicitSave")).autowire();
    SecurityContextRepository repository = this.infra.getContext().getBean(SecurityContextRepository.class);
    // @formatter:off
		MvcResult result = this.mvc.perform(formLogin())
				.andExpect(status().is3xxRedirection())
				.andReturn();
		// @formatter:on
    assertThat(repository.loadContext(new MockServerHttpExchange(result.getRequest(), result.getResponse()))
            .getAuthentication()).isNotNull();
  }

  @Test
  public void getWhenUsingInterceptUrlExpressionsThenAuthorizesAccordingly() throws Exception {
    this.infra.configLocations(xml("InterceptUrlExpressions")).autowire();
    // @formatter:off
		this.mvc.perform(get("/protected").with(adminCredentials()))
				.andExpect(status().isOk());
		this.mvc.perform(get("/protected").with(userCredentials()))
				.andExpect(status().isForbidden());
		this.mvc.perform(get("/unprotected").with(userCredentials()))
				.andExpect(status().isOk());
		// @formatter:on
  }

  @Test
  public void getWhenUsingCustomExpressionHandlerThenAuthorizesAccordingly() throws Exception {
    this.infra.configLocations(xml("ExpressionHandler")).autowire();
    PermissionEvaluator permissionEvaluator = this.infra.getContext().getBean(PermissionEvaluator.class);
    given(permissionEvaluator.hasPermission(any(Authentication.class), any(Object.class), any(Object.class)))
            .willReturn(false);
    // @formatter:off
		this.mvc.perform(get("/").with(userCredentials()))
				.andExpect(status().isForbidden());
		// @formatter:on
    verify(permissionEvaluator).hasPermission(any(Authentication.class), any(Object.class), any(Object.class));
  }

  @Test
  public void configureWhenProtectingLoginPageThenWarningLogged() {
    ByteArrayOutputStream baos = new ByteArrayOutputStream();
    redirectLogsTo(baos, DefaultFilterChainValidator.class);
    this.infra.configLocations(xml("ProtectedLoginPage")).autowire();
    assertThat(baos.toString()).contains("[WARN]");
  }

  @Test
  public void configureWhenProtectingLoginPageAuthorizationManagerThenWarningLogged() {
    ByteArrayOutputStream baos = new ByteArrayOutputStream();
    redirectLogsTo(baos, DefaultFilterChainValidator.class);
    this.infra.configLocations(xml("ProtectedLoginPageAuthorizationManager")).autowire();
    assertThat(baos.toString()).contains("[WARN]");
  }

  @Test
  public void configureWhenUsingDisableUrlRewritingThenRedirectIsNotEncodedByResponse()
          throws Exception {
    this.infra.configLocations(xml("DisableUrlRewriting")).autowire();
    MockRequest request = new MockRequest("GET", "/");
    MockResponse response = new MockResponse();
    FilterChainProxy proxy = this.infra.getContext().getBean(FilterChainProxy.class);
    proxy.doFilter(new MockServerHttpExchange(request), (req) -> {
    });
    assertThat(response.getStatus()).isEqualTo(HttpStatus.SC_MOVED_TEMPORARILY);
    assertThat(response.getRedirectedUrl()).isEqualTo("/login");
  }

  @Test
  public void configureWhenUsingDisableUrlRewritingAndCustomRepositoryThenRedirectIsNotEncodedByResponse()
          throws Exception {
    this.infra.configLocations(xml("DisableUrlRewriting-NullSecurityContextRepository")).autowire();
    MockRequest request = new MockRequest("GET", "/");
    MockResponse responseToSpy = spy(new MockResponse());
    FilterChainProxy proxy = this.infra.getContext().getBean(FilterChainProxy.class);
    proxy.doFilter(new MockServerHttpExchange(request), (req) -> {
      req.getWriter().write("encodeRedirect");
    });
    verify(responseToSpy, never()).encodeRedirectURL(any());
    verify(responseToSpy, never()).encodeURL(any());
    assertThat(responseToSpy.getContentAsString()).isEqualTo("encodeRedirect");
  }

  @Test
  public void loginWhenConfiguredWithNoInternalAuthenticationProvidersThenSuccessfullyAuthenticates()
          throws Exception {
    this.infra.configLocations(xml("NoInternalAuthenticationProviders")).autowire();
    // @formatter:off
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "password");
		this.mvc.perform(loginRequest)
				.andExpect(redirectedUrl("/"));
		// @formatter:on
  }

  @Test
  public void loginWhenUsingDefaultsThenErasesCredentialsAfterAuthentication() throws Exception {
    this.infra.configLocations(xml("HttpBasic")).autowire();
    // @formatter:off
		this.mvc.perform(get("/password").with(userCredentials()))
				.andExpect(content().string(""));
		// @formatter:on
  }

  @Test
  public void loginWhenAuthenticationManagerConfiguredToEraseCredentialsThenErasesCredentialsAfterAuthentication()
          throws Exception {
    this.infra.configLocations(xml("AuthenticationManagerEraseCredentials")).autowire();
    // @formatter:off
		this.mvc.perform(get("/password").with(userCredentials()))
				.andExpect(content().string(""));
		// @formatter:on
  }

  /**
   * SEC-2020
   */
  @Test
  public void loginWhenAuthenticationManagerRefConfiguredToKeepCredentialsThenKeepsCredentialsAfterAuthentication()
          throws Exception {
    this.infra.configLocations(xml("AuthenticationManagerRefKeepCredentials")).autowire();
    // @formatter:off
		this.mvc.perform(get("/password").with(userCredentials()))
				.andExpect(content().string("password"));
		// @formatter:on
  }

  @Test
  public void loginWhenAuthenticationManagerRefIsNotAProviderManagerThenKeepsCredentialsAccordingly()
          throws Exception {
    this.infra.configLocations(xml("AuthenticationManagerRefNotProviderManager")).autowire();
    // @formatter:off
		this.mvc.perform(get("/password").with(userCredentials()))
				.andExpect(content().string("password"));
		// @formatter:on
  }

  @Test
  public void loginWhenUsingCustomAuthenticationDetailsSourceRefThenAuthenticationSourcesDetailsAccordingly()
          throws Exception {
    this.infra.configLocations(xml("CustomAuthenticationDetailsSourceRef")).autowire();
    Object details = mock(Object.class);
    AuthenticationDetailsSource source = this.infra.getContext().getBean(AuthenticationDetailsSource.class);
    given(source.buildDetails(any(Object.class))).willReturn(details);
    MockRequestCustomizer x509 = x509(
            "classpath:infra/security/config/http/MiscHttpConfigTests-certificate.pem");
    // @formatter:off
		this.mvc.perform(get("/details").with(userCredentials()))
				.andExpect(content().string(details.getClass().getName()));
		this.mvc.perform(get("/details").with(x509))
				.andExpect(content().string(details.getClass().getName()));
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "password")
				.with(csrf());
		MockSession session = (MockSession) this.mvc.perform(loginRequest)
				.andReturn()
				.getRequest()
				.getSession(false);
		this.mvc.perform(get("/details").session(session))
				.andExpect(content().string(details.getClass().getName()));
		// @formatter:on
  }

  @Test
  public void loginWhenUsingJaasApiProvisionThenJaasSubjectContainsUsername() throws Exception {
    this.infra.configLocations(xml("Jaas")).autowire();
    AuthorityGranter granter = this.infra.getContext().getBean(AuthorityGranter.class);
    given(granter.grant(any(Principal.class))).willReturn(new HashSet<>(Arrays.asList("USER")));
    // @formatter:off
		this.mvc.perform(get("/username").with(userCredentials()))
				.andExpect(content().string("user"));
		// @formatter:on
  }

  @Test
  public void getWhenUsingCustomRequestRejectedHandlerThenRequestRejectedHandlerIsInvoked() throws Exception {
    this.infra.configLocations(xml("RequestRejectedHandler")).autowire();
    MockResponse response = new MockResponse();
    RequestRejectedException rejected = new RequestRejectedException("failed");
    HttpFirewall firewall = this.infra.getContext().getBean(HttpFirewall.class);
    RequestRejectedHandler requestRejectedHandler = this.infra.getContext().getBean(RequestRejectedHandler.class);
    given(firewall.getFirewalledContext(any(ServerHttpExchange.class))).willThrow(rejected);
    this.mvc.perform(get("/unprotected"));
    verify(requestRejectedHandler).handle(any(), any());
  }

  @Test
  public void getWhenUsingCustomAccessDecisionManagerThenAuthorizesAccordingly() throws Exception {
    this.infra.configLocations(xml("CustomAccessDecisionManager")).autowire();
    // @formatter:off
		this.mvc.perform(get("/unprotected").with(userCredentials()))
				.andExpect(status().isForbidden());
		// @formatter:on
  }

  @Test
  public void asyncDispatchWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    this.infra.configLocations(xml("WithSecurityContextHolderStrategy")).autowire();
    // @formatter:off
		MockHttpRequestBuilder requestWithBob = get("/name").with(user("Bob"));
		MvcResult mvcResult = this.mvc.perform(requestWithBob)
				.andExpect(request().asyncStarted())
				.andReturn();
		this.mvc.perform(asyncDispatch(mvcResult))
				.andExpect(status().isOk())
				.andExpect(content().string("Bob"));
		// @formatter:on
    verify(this.infra.getContext().getBean(SecurityContextHolderStrategy.class), atLeastOnce()).getContext();
  }

  /**
   * SEC-1893
   */
  @Test
  public void authenticateWhenUsingPortMapperThenRedirectsAppropriately() throws Exception {
    this.infra.configLocations(xml("PortsMappedRequiresHttps")).autowire();
    // @formatter:off
		MockSession session = (MockSession) this.mvc.perform(get("https://localhost:9080/protected"))
				.andExpect(redirectedUrl("/login"))
				.andReturn()
				.getRequest()
				.getSession(false);
		MockHttpRequestBuilder loginRequest = post("/login")
				.param("username", "user")
				.param("password", "password")
				.session(session)
				.with(csrf());
		session = (MockSession) this.mvc.perform(loginRequest)
				.andExpect(RequestCacheResultMatcher.redirectToCachedRequest())
				.andReturn()
				.getRequest()
				.getSession(false);
		this.mvc.perform(get("http://localhost:9080/protected").session(session))
				.andExpect(redirectedUrl("https://localhost:9443/protected"));
		// @formatter:on
  }

  private void redirectLogsTo(OutputStream os, Class<?> clazz) {
    Logger logger = (Logger) LoggerFactory.getLogger(clazz);
    Appender<ILoggingEvent> appender = mock(Appender.class);
    given(appender.isStarted()).willReturn(true);
    willAnswer(writeTo(os)).given(appender).doAppend(any(ILoggingEvent.class));
    logger.addAppender(appender);
  }

  private Answer<ILoggingEvent> writeTo(OutputStream os) {
    return (invocation) -> {
      os.write(invocation.getArgument(0).toString().getBytes());
      return null;
    };
  }

  private void assertThatFiltersMatchExpectedAutoConfigList() {
    assertThatFiltersMatchExpectedAutoConfigList("/");
  }

  private void assertThatFiltersMatchExpectedAutoConfigList(String url) {
    Iterator<Filter> filters = getFilters(url).iterator();
    assertThat(filters.next()).isInstanceOf(SecurityContextHolderFilter.class);
    assertThat(filters.next()).isInstanceOf(WebAsyncManagerIntegrationFilter.class);
    assertThat(filters.next()).isInstanceOf(HeaderWriterFilter.class);
    assertThat(filters.next()).isInstanceOf(CsrfFilter.class);
    assertThat(filters.next()).isInstanceOf(LogoutFilter.class);
    assertThat(filters.next()).isInstanceOf(UsernamePasswordAuthenticationFilter.class);
    assertThat(filters.next()).isInstanceOf(DefaultResourcesFilter.class);
    assertThat(filters.next()).isInstanceOf(DefaultLoginPageGeneratingFilter.class);
    assertThat(filters.next()).isInstanceOf(DefaultLogoutPageGeneratingFilter.class);
    assertThat(filters.next()).isInstanceOf(BasicAuthenticationFilter.class);
    assertThat(filters.next()).isInstanceOf(RequestCacheAwareFilter.class);
    assertThat(filters.next()).isInstanceOf(AnonymousAuthenticationFilter.class);
    assertThat(filters.next()).isInstanceOf(ExceptionTranslationFilter.class);
    assertThat(filters.next()).isInstanceOf(AuthorizationFilter.class);
  }

  private <T extends Filter> T getFilter(Class<T> filterClass) {
    return (T) getFilters("/").stream().filter(filterClass::isInstance).findFirst().orElse(null);
  }

  private List<Filter> getFilters(String url) {
    FilterChainProxy proxy = this.infra.getContext().getBean(FilterChainProxy.class);
    return proxy.getFilters(url);
  }

  private static MockRequestCustomizer userCredentials() {
    return httpBasic("user", "password");
  }

  private static MockRequestCustomizer adminCredentials() {
    return httpBasic("admin", "password");
  }

  private static MockRequestCustomizer postCredentials() {
    return httpBasic("poster", "password");
  }

  private static String xml(String configName) {
    return CONFIG_LOCATION_PREFIX + "-" + configName + ".xml";
  }

  @RestController
  static class BasicController {

    @RequestMapping("/unprotected")
    String unprotected() {
      return "ok";
    }

    @RequestMapping("/protected")
    String protectedMethod(@AuthenticationPrincipal String name) {
      return name;
    }

  }

  @RestController
  static class CustomKeyController {

    @GetMapping("/customKey")
    String customKey() {
      Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
      if (authentication != null && authentication instanceof AnonymousAuthenticationToken) {
        return String.valueOf(((AnonymousAuthenticationToken) authentication).getKeyHash());
      }
      return null;
    }

  }

  @RestController
  static class AuthenticationController {

    @GetMapping("/password")
    String password(Authentication authentication) {
      return (String) authentication.getCredentials();
    }

    @GetMapping("/roles")
    String roles(Authentication authentication) {
      return authentication.getAuthorities()
              .stream()
              .map(GrantedAuthority::getAuthority)
              .collect(Collectors.joining(","));
    }

    @GetMapping("/details")
    String details(Authentication authentication) {
      return authentication.getDetails().getClass().getName();
    }

    @GetMapping("/name")
    Callable<String> name(Authentication authentication) {
      return () -> authentication.getName();
    }

  }

  @RestController
  static class JaasController {

    @GetMapping("/username")
    String username() {
      Subject subject = Subject.current();
      return subject.getPrincipals().iterator().next().getName();
    }

  }

  public static class JaasLoginModule implements LoginModule {

    private Subject subject;

    @Override
    public void initialize(Subject subject, CallbackHandler callbackHandler, Map<String, ?> sharedState,
            Map<String, ?> options) {
      this.subject = subject;
    }

    @Override
    public boolean login() {
      return this.subject.getPrincipals().add(() -> "user");
    }

    @Override
    public boolean commit() {
      return true;
    }

    @Override
    public boolean abort() {
      return true;
    }

    @Override
    public boolean logout() {
      return true;
    }

  }

  static class MockAuthenticationManager implements AuthenticationManager {

    @Override
    public Authentication authenticate(Authentication authentication) {
      return new TestingAuthenticationToken(authentication.getPrincipal(), authentication.getCredentials(),
              AuthorityUtils.createAuthorityList("ROLE_USER"));
    }

  }

}
