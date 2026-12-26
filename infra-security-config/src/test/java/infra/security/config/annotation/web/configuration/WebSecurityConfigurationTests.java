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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.io.Serializable;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.List;

import infra.beans.BeansException;
import infra.beans.factory.BeanCreationException;
import infra.beans.factory.InitializationBeanPostProcessor;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.core.Ordered;
import infra.core.annotation.Order;
import infra.expression.EvaluationContext;
import infra.expression.Expression;
import infra.security.access.PermissionEvaluator;
import infra.security.access.expression.AbstractSecurityExpressionHandler;
import infra.security.access.expression.SecurityExpressionHandler;
import infra.security.access.hierarchicalroles.RoleHierarchy;
import infra.security.access.hierarchicalroles.RoleHierarchyImpl;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.config.users.AuthenticationTestConfiguration;
import infra.security.core.Authentication;
import infra.security.web.FilterChainProxy;
import infra.security.web.FilterInvocation;
import infra.security.web.SecurityFilterChain;
import infra.security.web.access.AuthorizationManagerWebInvocationPrivilegeEvaluator;
import infra.security.web.access.RequestMatcherDelegatingWebInvocationPrivilegeEvaluator;
import infra.security.web.access.WebInvocationPrivilegeEvaluator;
import infra.security.web.access.expression.WebExpressionAuthorizationManager;
import infra.test.web.mock.MockMvc;
import infra.util.ReflectionUtils;
import infra.web.Filter;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import static infra.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link WebSecurityConfiguration}.
 *
 * @author Rob Winch
 * @author Joe Grandja
 * @author Evgeniy Cheban
 * @author Marcus Da Coregio
 */
@ExtendWith(InfraTestContextExtension.class)
public class WebSecurityConfigurationTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  public InfraTestContext child = new InfraTestContext(this);

  @Autowired
  private MockMvc mockMvc;

  @Test
  public void loadConfigWhenSecurityFilterChainsHaveOrderThenFilterChainsOrdered() {
    this.spring.register(SortedSecurityFilterChainConfig.class).autowire();
    FilterChainProxy filterChainProxy = this.spring.getContext().getBean(FilterChainProxy.class);
    List<SecurityFilterChain> filterChains = filterChainProxy.getFilterChains();
    assertThat(filterChains).hasSize(4);
    MockRequest request = new MockRequest("GET", "/role1/**");
    assertThat(filterChains.get(0).matches(new MockServerHttpExchange(request))).isTrue();
    request = new MockRequest("GET", "/role2/**");
    assertThat(filterChains.get(1).matches(new MockServerHttpExchange(request))).isTrue();
    request = new MockRequest("GET", "/role3/**");
    assertThat(filterChains.get(2).matches(new MockServerHttpExchange(request))).isTrue();
    request = new MockRequest("GET", "/**");
    assertThat(filterChains.get(3).matches(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void loadConfigWhenSecurityFilterChainsHaveOrderOnBeanDefinitionsThenFilterChainsOrdered() {
    this.spring.register(OrderOnBeanDefinitionsSecurityFilterChainConfig.class).autowire();
    FilterChainProxy filterChainProxy = this.spring.getContext().getBean(FilterChainProxy.class);
    List<SecurityFilterChain> filterChains = filterChainProxy.getFilterChains();
    assertThat(filterChains).hasSize(2);
    MockRequest request = new MockRequest("GET", "/role1/**");
    assertThat(filterChains.get(0).matches(new MockServerHttpExchange(request))).isTrue();
    request = new MockRequest("GET", "/role2/**");
    assertThat(filterChains.get(1).matches(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void loadConfigWhenWebInvocationPrivilegeEvaluatorSetThenIsRegistered() {
    PrivilegeEvaluatorConfigurerAdapterConfig.PRIVILEGE_EVALUATOR = mock(WebInvocationPrivilegeEvaluator.class);
    this.spring.register(PrivilegeEvaluatorConfigurerAdapterConfig.class).autowire();
    assertThat(this.spring.getContext().getBean(WebInvocationPrivilegeEvaluator.class))
            .isSameAs(PrivilegeEvaluatorConfigurerAdapterConfig.PRIVILEGE_EVALUATOR);
  }

  @Test
  public void loadConfigWhenSecurityExpressionHandlerSetThenIsRegistered() {
    this.spring.register(WebSecurityExpressionHandlerConfig.class).autowire();
    assertThat(this.spring.getContext().getBean("webSecurityExpressionHandler", SecurityExpressionHandler.class))
            .isSameAs(this.spring.getContext().getBean("mock"));
  }

  @Test
  public void loadConfigWhenSecurityExpressionHandlerIsNullThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.register(NullWebSecurityExpressionHandlerConfig.class).autowire())
            .havingRootCause()
            .isExactlyInstanceOf(IllegalArgumentException.class);
  }

  @Test
  public void loadConfigWhenDefaultSecurityExpressionHandlerThenDefaultIsRegistered() {
    this.spring.register(WebSecurityExpressionHandlerDefaultsConfig.class).autowire();
    assertThat(this.spring.getContext().getBean(SecurityExpressionHandler.class))
            .isInstanceOf(AbstractSecurityExpressionHandler.class);
  }

  @Test
  public void securityExpressionHandlerWhenRoleHierarchyBeanThenRoleHierarchyUsed() {
    this.spring.register(WebSecurityExpressionHandlerRoleHierarchyBeanConfig.class).autowire();
    TestingAuthenticationToken authentication = new TestingAuthenticationToken("user", "notused", "ROLE_ADMIN");
    FilterInvocation invocation = new FilterInvocation(new MockServerHttpExchange(new MockRequest("GET", "")), new MockFilterChain());
    AbstractSecurityExpressionHandler handler = this.spring.getContext()
            .getBean(AbstractSecurityExpressionHandler.class);
    EvaluationContext evaluationContext = handler.createEvaluationContext(authentication, invocation);
    Expression expression = handler.getExpressionParser().parseExpression("hasRole('ROLE_USER')");
    boolean granted = expression.getValue(evaluationContext, Boolean.class);
    assertThat(granted).isTrue();
  }

  @Test
  public void securityExpressionHandlerWhenPermissionEvaluatorBeanThenPermissionEvaluatorUsed() {
    this.spring.register(WebSecurityExpressionHandlerPermissionEvaluatorBeanConfig.class).autowire();
    TestingAuthenticationToken authentication = new TestingAuthenticationToken("user", "notused");
    FilterInvocation invocation = new FilterInvocation(new MockServerHttpExchange(new MockRequest("GET", "")), new MockFilterChain());
    AbstractSecurityExpressionHandler handler = this.spring.getContext()
            .getBean(AbstractSecurityExpressionHandler.class);
    EvaluationContext evaluationContext = handler.createEvaluationContext(authentication, invocation);
    Expression expression = handler.getExpressionParser().parseExpression("hasPermission(#study,'DELETE')");
    boolean granted = expression.getValue(evaluationContext, Boolean.class);
    assertThat(granted).isTrue();
  }

  @Test
  public void loadConfigWhenDefaultWebInvocationPrivilegeEvaluatorThenRequestMatcherIsRegistered() {
    this.spring.register(WebInvocationPrivilegeEvaluatorDefaultsConfig.class).autowire();
    assertThat(this.spring.getContext().getBean(WebInvocationPrivilegeEvaluator.class))
            .isInstanceOf(RequestMatcherDelegatingWebInvocationPrivilegeEvaluator.class);
  }

  @Test
  public void loadConfigWhenSecurityFilterChainBeanThenDefaultWebInvocationPrivilegeEvaluatorIsRegistered() {
    this.spring.register(AuthorizeRequestsFilterChainConfig.class).autowire();

    assertThat(this.spring.getContext().getBean(WebInvocationPrivilegeEvaluator.class))
            .isInstanceOf(RequestMatcherDelegatingWebInvocationPrivilegeEvaluator.class);
  }

  // SEC-2303
  @Test
  public void loadConfigWhenDefaultSecurityExpressionHandlerThenBeanResolverSet() throws Exception {
    this.spring.register(DefaultExpressionHandlerSetsBeanResolverConfig.class).autowire();
    this.mockMvc.perform(get("/")).andExpect(status().isOk());
    this.mockMvc.perform(post("/")).andExpect(status().isForbidden());
  }

  // SEC-2461
  @Test
  public void loadConfigWhenMultipleWebSecurityConfigurationThenContextLoads() {
    this.spring.register(ParentConfig.class).autowire();
    this.child.register(ChildConfig.class);
    this.child.getContext().setParent(this.spring.getContext());
    this.child.autowire();
    assertThat(this.spring.getContext().getBean("infraSecurityFilterChain")).isNotNull();
    assertThat(this.child.getContext().getBean("infraSecurityFilterChain")).isNotNull();
    assertThat(this.spring.getContext().containsBean("infraSecurityFilterChain")).isTrue();
    assertThat(this.child.getContext().containsBean("infraSecurityFilterChain")).isTrue();
  }

  // SEC-2773
  @Test
  public void getMethodDelegatingApplicationListenerWhenWebSecurityConfigurationThenIsStatic() {
    Method method = ReflectionUtils.getMethod(WebSecurityConfiguration.class, "delegatingApplicationListener", (Class<?>[]) null);
    assertThat(Modifier.isStatic(method.getModifiers())).isTrue();
  }

  @Test
  public void loadConfigWhenOnlyWebSecurityCustomizerThenDefaultFilterChainCreated() {
    this.spring.register(WebSecurityCustomizerConfig.class).autowire();
    FilterChainProxy filterChainProxy = this.spring.getContext().getBean(FilterChainProxy.class);
    List<SecurityFilterChain> filterChains = filterChainProxy.getFilterChains();
    assertThat(filterChains).hasSize(3);
    MockRequest request = new MockRequest("GET", "/ignore1");
    assertThat(filterChains.get(0).matches(new MockServerHttpExchange(request))).isTrue();
    assertThat(filterChains.get(0).getFilters()).isEmpty();
    request = new MockRequest("GET", "/ignore2");
    assertThat(filterChains.get(1).matches(new MockServerHttpExchange(request))).isTrue();
    assertThat(filterChains.get(1).getFilters()).isEmpty();
    request = new MockRequest("GET", "/test/**");
    assertThat(filterChains.get(2).matches(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void loadConfigWhenWebSecurityCustomizerAndFilterChainThenFilterChainsOrdered() {
    this.spring.register(CustomizerAndFilterChainConfig.class).autowire();
    FilterChainProxy filterChainProxy = this.spring.getContext().getBean(FilterChainProxy.class);
    List<SecurityFilterChain> filterChains = filterChainProxy.getFilterChains();
    assertThat(filterChains).hasSize(3);
    MockRequest request = new MockRequest("GET", "/ignore1");
    assertThat(filterChains.get(0).matches(new MockServerHttpExchange(request))).isTrue();
    assertThat(filterChains.get(0).getFilters()).isEmpty();
    request = new MockRequest("GET", "/ignore2");
    assertThat(filterChains.get(1).matches(new MockServerHttpExchange(request))).isTrue();
    assertThat(filterChains.get(1).getFilters()).isEmpty();
    request = new MockRequest("GET", "/role1/**");
    assertThat(filterChains.get(2).matches(new MockServerHttpExchange(request))).isTrue();
    request = new MockRequest("GET", "/test/**");
    assertThat(filterChains.get(2).matches(new MockServerHttpExchange(request))).isFalse();
  }

  @Test
  public void loadConfigWhenCustomizersHaveOrderThenCustomizersOrdered() {
    this.spring.register(OrderedCustomizerConfig.class).autowire();
    FilterChainProxy filterChainProxy = this.spring.getContext().getBean(FilterChainProxy.class);
    List<SecurityFilterChain> filterChains = filterChainProxy.getFilterChains();
    assertThat(filterChains).hasSize(3);
    MockRequest request = new MockRequest("GET", "/ignore1");
    assertThat(filterChains.get(0).matches(new MockServerHttpExchange(request))).isTrue();
    assertThat(filterChains.get(0).getFilters()).isEmpty();
    request = new MockRequest("GET", "/ignore2");
    assertThat(filterChains.get(1).matches(new MockServerHttpExchange(request))).isTrue();
    assertThat(filterChains.get(1).getFilters()).isEmpty();
  }

  @Test
  public void loadConfigWhenTwoSecurityFilterChainsThenRequestMatcherDelegatingWebInvocationPrivilegeEvaluator() {
    this.spring.register(TwoSecurityFilterChainConfig.class).autowire();
    assertThat(this.spring.getContext().getBean(WebInvocationPrivilegeEvaluator.class))
            .isInstanceOf(RequestMatcherDelegatingWebInvocationPrivilegeEvaluator.class);
  }

  @Test
  public void loadConfigWhenTwoSecurityFilterChainDebugThenRequestMatcherDelegatingWebInvocationPrivilegeEvaluator() {
    this.spring.register(TwoSecurityFilterChainConfig.class).autowire();
    assertThat(this.spring.getContext().getBean(WebInvocationPrivilegeEvaluator.class))
            .isInstanceOf(RequestMatcherDelegatingWebInvocationPrivilegeEvaluator.class);
  }

  // gh-10554
  @Test
  public void loadConfigWhenMultipleSecurityFilterChainsThenWebInvocationPrivilegeEvaluatorApplySecurity() {
    this.spring.register(MultipleSecurityFilterChainConfig.class).autowire();
    WebInvocationPrivilegeEvaluator privilegeEvaluator = this.spring.getContext()
            .getBean(WebInvocationPrivilegeEvaluator.class);
    assertUserPermissions(privilegeEvaluator);
    assertAdminPermissions(privilegeEvaluator);
    assertAnotherUserPermission(privilegeEvaluator);
  }

  // gh-10554
  @Test
  public void loadConfigWhenMultipleSecurityFilterChainAndIgnoringThenWebInvocationPrivilegeEvaluatorAcceptsNullAuthenticationOnIgnored() {
    this.spring.register(MultipleSecurityFilterChainIgnoringConfig.class).autowire();
    WebInvocationPrivilegeEvaluator privilegeEvaluator = this.spring.getContext()
            .getBean(WebInvocationPrivilegeEvaluator.class);
    assertUserPermissions(privilegeEvaluator);
    assertAdminPermissions(privilegeEvaluator);
    assertAnotherUserPermission(privilegeEvaluator);
    // null authentication
    assertThat(privilegeEvaluator.isAllowed("/user", null)).isFalse();
    assertThat(privilegeEvaluator.isAllowed("/admin", null)).isFalse();
    assertThat(privilegeEvaluator.isAllowed("/another", null)).isTrue();
    assertThat(privilegeEvaluator.isAllowed("/ignoring1", null)).isTrue();
    assertThat(privilegeEvaluator.isAllowed("/ignoring1/child", null)).isTrue();
  }

  @Test
  public void loadConfigWhenUsePathPatternThenEvaluates() {
    this.spring.register(UsePathPatternConfig.class).autowire();
    WebInvocationPrivilegeEvaluator privilegeEvaluator = this.spring.getContext()
            .getBean(WebInvocationPrivilegeEvaluator.class);
    assertUserPermissions(privilegeEvaluator);
    assertAdminPermissions(privilegeEvaluator);
    assertAnotherUserPermission(privilegeEvaluator);
    // null authentication
    assertThat(privilegeEvaluator.isAllowed("/user", null)).isFalse();
    assertThat(privilegeEvaluator.isAllowed("/admin", null)).isFalse();
    assertThat(privilegeEvaluator.isAllowed("/another", null)).isTrue();
    assertThat(privilegeEvaluator.isAllowed("/ignoring1", null)).isTrue();
    assertThat(privilegeEvaluator.isAllowed("/ignoring1/child", null)).isTrue();
    AuthorizationManagerWebInvocationPrivilegeEvaluator.HttpContextTransformer requestTransformer = this.spring
            .getContext()
            .getBean(AuthorizationManagerWebInvocationPrivilegeEvaluator.HttpContextTransformer.class);
    verify(requestTransformer, atLeastOnce()).transform(any());

  }

  @Test
  public void loadConfigWhenTwoSecurityFilterChainsPresentAndSecondWithAnyRequestThenException() {
    assertThatExceptionOfType(BeanCreationException.class)
            .isThrownBy(() -> this.spring.register(MultipleAnyRequestSecurityFilterChainConfig.class).autowire())
            .havingRootCause()
            .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  public void avoidUnnecessaryHttpSecurityInstantiationWhenProvideOneSecurityFilterChain() {
    this.spring.register(SecurityFilterChainConfig.class).autowire();
    assertThat(this.spring.getContext().getBean(CountHttpSecurityBeanPostProcessor.class).instantiationCount)
            .isEqualTo(1);
  }

  private void assertAnotherUserPermission(WebInvocationPrivilegeEvaluator privilegeEvaluator) {
    Authentication anotherUser = new TestingAuthenticationToken("anotherUser", "password", "ROLE_ANOTHER");
    assertThat(privilegeEvaluator.isAllowed("/user", anotherUser)).isFalse();
    assertThat(privilegeEvaluator.isAllowed("/admin", anotherUser)).isFalse();
    assertThat(privilegeEvaluator.isAllowed("/another", anotherUser)).isTrue();
  }

  private void assertAdminPermissions(WebInvocationPrivilegeEvaluator privilegeEvaluator) {
    Authentication admin = new TestingAuthenticationToken("admin", "password", "ROLE_ADMIN");
    assertThat(privilegeEvaluator.isAllowed("/user", admin)).isFalse();
    assertThat(privilegeEvaluator.isAllowed("/admin", admin)).isTrue();
    assertThat(privilegeEvaluator.isAllowed("/another", admin)).isTrue();
  }

  private void assertUserPermissions(WebInvocationPrivilegeEvaluator privilegeEvaluator) {
    Authentication user = new TestingAuthenticationToken("user", "password", "ROLE_USER");
    assertThat(privilegeEvaluator.isAllowed("/user", user)).isTrue();
    assertThat(privilegeEvaluator.isAllowed("/admin", user)).isFalse();
    assertThat(privilegeEvaluator.isAllowed("/another", user)).isTrue();
  }

  @Configuration
  @EnableWebSecurity
  @Import(CountHttpSecurityBeanPostProcessor.class)
  static class SecurityFilterChainConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.authorizeHttpRequests((authorize) -> authorize.anyRequest().authenticated()).build();
    }

  }

  static class CountHttpSecurityBeanPostProcessor implements InitializationBeanPostProcessor {

    int instantiationCount = 0;

    @Override
    public Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
      if (bean instanceof HttpSecurity) {
        this.instantiationCount++;
      }
      return bean;
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(AuthenticationTestConfiguration.class)
  static class SortedSecurityFilterChainConfig {

    @Order(1)
    @Bean
    SecurityFilterChain filterChain1(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.securityMatcher(pathPattern("/role1/**"))
					.authorizeHttpRequests((authorize) -> authorize
							.anyRequest().hasRole("1")
					)
					.build();
			// @formatter:on
    }

    @Order(2)
    @Bean
    SecurityFilterChain filterChain2(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.securityMatcher(pathPattern("/role2/**"))
					.authorizeHttpRequests((authorize) -> authorize
							.anyRequest().hasRole("2")
					)
					.build();
			// @formatter:on
    }

    @Order(3)
    @Bean
    SecurityFilterChain filterChain3(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.securityMatcher(pathPattern("/role3/**"))
					.authorizeHttpRequests((authorize) -> authorize
							.anyRequest().hasRole("3")
					)
					.build();
			// @formatter:on
    }

    @Bean
    SecurityFilterChain filterChain4(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().hasRole("4")
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(AuthenticationTestConfiguration.class)
  static class OrderOnBeanDefinitionsSecurityFilterChainConfig {

    @Bean
    @Order(1)
    SecurityFilterChain securityFilterChain1(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.securityMatcher(pathPattern("/role1/**"))
					.authorizeHttpRequests((authorize) -> authorize
							.anyRequest().hasRole("1")
					)
					.build();
			// @formatter:on
    }

    @Bean
    TestSecurityFilterChain securityFilterChain2(HttpSecurity http) throws Exception {
      return new TestSecurityFilterChain();
    }

    @Order(2)
    static class TestSecurityFilterChain implements SecurityFilterChain {

      @Override
      public boolean matches(ServerHttpExchange request) {
        return true;
      }

      @Override
      public List<Filter> getFilters() {
        return new ArrayList<>();
      }

    }

  }

  @Configuration
  @EnableWebSecurity
  static class PrivilegeEvaluatorConfigurerAdapterConfig {

    static WebInvocationPrivilegeEvaluator PRIVILEGE_EVALUATOR;

    @Bean
    WebSecurityCustomizer webSecurityCustomizer() {
      return (web) -> web.privilegeEvaluator(PRIVILEGE_EVALUATOR);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class WebSecurityExpressionHandlerConfig {

    SecurityExpressionHandler<FilterInvocation> expressionHandler = mock(SecurityExpressionHandler.class);

    @Bean
    WebSecurityCustomizer webSecurityCustomizer() {
      return (web) -> web.expressionHandler(this.expressionHandler);
    }

    @Bean("mock")
    SecurityExpressionHandler<FilterInvocation> expressionHandler() {
      return this.expressionHandler;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NullWebSecurityExpressionHandlerConfig {

    @Bean
    WebSecurityCustomizer webSecurityCustomizer() {
      return (web) -> web.expressionHandler(null);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class WebSecurityExpressionHandlerDefaultsConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class WebSecurityExpressionHandlerRoleHierarchyBeanConfig {

    @Bean
    RoleHierarchy roleHierarchy() {
      return RoleHierarchyImpl.fromHierarchy("ROLE_ADMIN > ROLE_USER");
    }

  }

  @Configuration
  @EnableWebSecurity
  static class WebSecurityExpressionHandlerPermissionEvaluatorBeanConfig {

    static final PermissionEvaluator PERMIT_ALL_PERMISSION_EVALUATOR = new PermissionEvaluator() {
      @Override
      public boolean hasPermission(Authentication authentication, Object targetDomainObject, Object permission) {
        return true;
      }

      @Override
      public boolean hasPermission(Authentication authentication, Serializable targetId, String targetType,
              Object permission) {
        return true;
      }
    };

    @Bean
    PermissionEvaluator permissionEvaluator() {
      return PERMIT_ALL_PERMISSION_EVALUATOR;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class WebInvocationPrivilegeEvaluatorDefaultsConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class AuthorizeRequestsFilterChainConfig {

    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class DefaultExpressionHandlerSetsBeanResolverConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http, WebExpressionAuthorizationManager.Builder authz)
            throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().access(authz.expression("request.method == 'GET' ? @b.grant() : @b.deny()"))
				);
			return http.build();
			// @formatter:on
    }

    @Bean
    WebExpressionAuthorizationManager.Builder authz() {
      return WebExpressionAuthorizationManager.withDefaults();
    }

    @Bean
    public MyBean b() {
      return new MyBean();
    }

    @RestController
    class HomeController {

      @GetMapping("/")
      String home() {
        return "home";
      }

    }

    static class MyBean {

      public boolean deny() {
        return false;
      }

      public boolean grant() {
        return true;
      }

    }

  }

  @Configuration
  @EnableWebSecurity
  static class ParentConfig {

    @Autowired
    void configureGlobal(AuthenticationManagerBuilder auth) throws Exception {
      auth.inMemoryAuthentication();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class ChildConfig {

  }

  @Configuration
  static class SubclassConfig extends WebSecurityConfiguration {

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  @Import(AuthenticationTestConfiguration.class)
  static class WebSecurityCustomizerConfig {

    @Bean
    public WebSecurityCustomizer webSecurityCustomizer() {
      return (web) -> web.ignoring().requestMatchers("/ignore1", "/ignore2");
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  @Import(AuthenticationTestConfiguration.class)
  static class CustomizerAndFilterChainConfig {

    @Bean
    public WebSecurityCustomizer webSecurityCustomizer() {
      return (web) -> web.ignoring().requestMatchers("/ignore1", "/ignore2");
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			return http
					.securityMatcher(pathPattern("/role1/**"))
					.authorizeHttpRequests((authorize) -> authorize
							.anyRequest().hasRole("1")
					)
					.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  @Import(AuthenticationTestConfiguration.class)
  static class OrderedCustomizerConfig {

    @Order(1)
    @Bean
    public WebSecurityCustomizer webSecurityCustomizer1() {
      return (web) -> web.ignoring().requestMatchers("/ignore1");
    }

    @Order(2)
    @Bean
    public WebSecurityCustomizer webSecurityCustomizer2() {
      return (web) -> web.ignoring().requestMatchers("/ignore2");
    }

  }

  @Configuration
  @EnableWebSecurity
  static class TwoSecurityFilterChainConfig {

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public SecurityFilterChain path1(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatchers((requests) -> requests.requestMatchers(pathPattern("/path1/**")))
				.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated());
			// @formatter:on
      return http.build();
    }

    @Bean
    @Order(Ordered.LOWEST_PRECEDENCE)
    public SecurityFilterChain permitAll(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll());
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity(debug = true)
  static class TwoSecurityFilterChainDebugConfig {

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public SecurityFilterChain path1(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.securityMatchers((requests) -> requests.requestMatchers(pathPattern("/path1/**")))
					.authorizeHttpRequests((requests) -> requests.anyRequest().authenticated());
			// @formatter:on
      return http.build();
    }

    @Bean
    @Order(Ordered.LOWEST_PRECEDENCE)
    public SecurityFilterChain permitAll(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll());
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @Import(AuthenticationTestConfiguration.class)
  static class MultipleSecurityFilterChainConfig {

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public SecurityFilterChain notAuthorized(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatchers((requests) -> requests.requestMatchers(pathPattern("/user")))
				.authorizeHttpRequests((requests) -> requests.anyRequest().hasRole("USER"));
			// @formatter:on
      return http.build();
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE + 1)
    public SecurityFilterChain path1(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatchers((requests) -> requests.requestMatchers(pathPattern("/admin")))
				.authorizeHttpRequests((requests) -> requests.anyRequest().hasRole("ADMIN"));
			// @formatter:on
      return http.build();
    }

    @Bean
    @Order(Ordered.LOWEST_PRECEDENCE)
    public SecurityFilterChain permitAll(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll());
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  @Import(AuthenticationTestConfiguration.class)
  static class MultipleSecurityFilterChainIgnoringConfig {

    @Bean
    public WebSecurityCustomizer webSecurityCustomizer() {
      return (web) -> web.ignoring().requestMatchers("/ignoring1/**");
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public SecurityFilterChain notAuthorized(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.securityMatchers((requests) -> requests.requestMatchers(pathPattern("/user")))
					.authorizeHttpRequests((requests) -> requests.anyRequest().hasRole("USER"));
			// @formatter:on
      return http.build();
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE + 1)
    public SecurityFilterChain admin(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.securityMatchers((requests) -> requests.requestMatchers(pathPattern("/admin")))
					.authorizeHttpRequests((requests) -> requests.anyRequest().hasRole("ADMIN"));
			// @formatter:on
      return http.build();
    }

    @Bean
    @Order(Ordered.LOWEST_PRECEDENCE)
    public SecurityFilterChain permitAll(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((requests) -> requests.anyRequest().permitAll());
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  @Import(AuthenticationTestConfiguration.class)
  static class UsePathPatternConfig {

    @Bean
    public WebSecurityCustomizer webSecurityCustomizer() {
      return (web) -> web.ignoring().requestMatchers("/ignoring1/**");
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public SecurityFilterChain notAuthorized(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatchers((requests) -> requests.requestMatchers(pathPattern("/user")))
				.authorizeHttpRequests((authorize) -> authorize.anyRequest().hasRole("USER"));
			// @formatter:on
      return http.build();
    }

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE + 1)
    public SecurityFilterChain admin(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityMatchers((requests) -> requests.requestMatchers(pathPattern("/admin")))
				.authorizeHttpRequests((authorize) -> authorize.anyRequest().hasRole("ADMIN"));
			// @formatter:on
      return http.build();
    }

    @Bean
    @Order(Ordered.LOWEST_PRECEDENCE)
    public SecurityFilterChain permitAll(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((authorize) -> authorize.anyRequest().permitAll());
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  @Import(AuthenticationTestConfiguration.class)
  static class MultipleAnyRequestSecurityFilterChainConfig {

    @Bean
    @Order(0)
    SecurityFilterChain api1(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((auth) -> auth.anyRequest().authenticated());
      return http.build();
    }

    @Bean
    @Order(1)
    SecurityFilterChain api2(HttpSecurity http) throws Exception {
      http.securityMatcher("/app/**").authorizeHttpRequests((auth) -> auth.anyRequest().authenticated());
      return http.build();
    }

  }

}
