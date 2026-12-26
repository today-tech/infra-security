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

package infra.security.config.annotation.web.configurers;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.util.List;
import java.util.stream.Collectors;

import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.builders.TestHttpSecurities;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.annotation.web.configuration.WebSecurityCustomizer;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.DefaultSecurityFilterChain;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.access.ExceptionTranslationFilter;
import infra.security.web.access.intercept.AuthorizationFilter;
import infra.security.web.authentication.AnonymousAuthenticationFilter;
import infra.security.web.authentication.UsernamePasswordAuthenticationFilter;
import infra.security.web.authentication.logout.LogoutFilter;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.security.web.context.request.async.WebAsyncManagerIntegrationFilter;
import infra.security.web.csrf.CsrfFilter;
import infra.security.web.csrf.CsrfToken;
import infra.security.web.csrf.CsrfTokenRepository;
import infra.security.web.csrf.CsrfTokenRequestHandler;
import infra.security.web.csrf.DefaultCsrfToken;
import infra.security.web.csrf.HttpSessionCsrfTokenRepository;
import infra.security.web.csrf.XorCsrfTokenRequestAttributeHandler;
import infra.security.web.header.HeaderWriterFilter;
import infra.security.web.savedrequest.RequestCacheAwareFilter;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.web.Filter;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static infra.security.config.Customizer.withDefaults;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 * @author Konstantin Volivach
 */
@ExtendWith(InfraTestContextExtension.class)
public class DefaultFiltersTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Test
  public void defaultTheWebSecurityConfigurerAdapter() {
    this.spring.register(FilterChainProxyBuilderMissingConfig.class);
    assertThat(this.spring.getContext().getBean(FilterChainProxy.class)).isNotNull();
  }

  @Test
  public void nullWebInvocationPrivilegeEvaluator() {
    this.spring.register(NullWebInvocationPrivilegeEvaluatorConfig.class, UserDetailsServiceConfig.class);
    List<SecurityFilterChain> filterChains = this.spring.getContext()
            .getBean(FilterChainProxy.class)
            .getFilterChains();
    assertThat(filterChains).hasSize(1);
    DefaultSecurityFilterChain filterChain = (DefaultSecurityFilterChain) filterChains.get(0);
    assertThat(filterChain.getRequestMatcher()).isInstanceOf(AnyRequestMatcher.class);
    assertThat(filterChain.getFilters()).hasSize(1);
    long filter = filterChain.getFilters()
            .stream()
            .filter((it) -> it instanceof UsernamePasswordAuthenticationFilter)
            .count();
    assertThat(filter).isEqualTo(1);
  }

  @Test
  public void filterChainProxyBuilderIgnoringResources() {
    this.spring.register(FilterChainProxyBuilderIgnoringConfig.class, UserDetailsServiceConfig.class);
    List<SecurityFilterChain> filterChains = this.spring.getContext()
            .getBean(FilterChainProxy.class)
            .getFilterChains();
    assertThat(filterChains).hasSize(2);
    DefaultSecurityFilterChain firstFilter = (DefaultSecurityFilterChain) filterChains.get(0);
    DefaultSecurityFilterChain secondFilter = (DefaultSecurityFilterChain) filterChains.get(1);
    assertThat(firstFilter.getFilters().isEmpty()).isEqualTo(true);
    assertThat(secondFilter.getRequestMatcher()).isInstanceOf(AnyRequestMatcher.class);
    List<Class<? extends Filter>> classes = secondFilter.getFilters()
            .stream()
            .map(Filter::getClass)
            .collect(Collectors.toList());
    assertThat(classes).contains(WebAsyncManagerIntegrationFilter.class);
    assertThat(classes).contains(SecurityContextHolderFilter.class);
    assertThat(classes).contains(HeaderWriterFilter.class);
    assertThat(classes).contains(LogoutFilter.class);
    assertThat(classes).contains(CsrfFilter.class);
    assertThat(classes).contains(RequestCacheAwareFilter.class);
    assertThat(classes).contains(AnonymousAuthenticationFilter.class);
    assertThat(classes).contains(ExceptionTranslationFilter.class);
    assertThat(classes).contains(AuthorizationFilter.class);
  }

  @Test
  public void defaultFiltersPermitAll() throws Exception {
    this.spring.register(DefaultFiltersConfigPermitAll.class, UserDetailsServiceConfig.class);
    MockResponse response = new MockResponse();
    MockRequest request = new MockRequest("POST", "/logout");
    CsrfToken csrfToken = new DefaultCsrfToken("X-CSRF-TOKEN", "_csrf", "BaseSpringSpec_CSRFTOKEN");
    CsrfTokenRepository repository = new HttpSessionCsrfTokenRepository();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    repository.saveToken(csrfToken, context);
    CsrfTokenRequestHandler handler = new XorCsrfTokenRequestAttributeHandler();
    handler.handle(context, () -> csrfToken);
    CsrfToken token = (CsrfToken) request.getAttribute(CsrfToken.class.getName());
    request.setParameter(token.getParameterName(), token.getToken());
    this.spring.getContext()
            .getBean("infraSecurityFilterChain", Filter.class)
            .doFilter(context, new MockFilterChain());
    assertThat(response.getRedirectedUrl()).isEqualTo("/login?logout");
  }

  @Configuration
  @EnableWebSecurity
  static class FilterChainProxyBuilderMissingConfig {

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  static class UserDetailsServiceConfig {

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user(), PasswordEncodedUser.admin());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NullWebInvocationPrivilegeEvaluatorConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      TestHttpSecurities.disableDefaults(http);
      http.formLogin(withDefaults());
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class FilterChainProxyBuilderIgnoringConfig {

    @Bean
    WebSecurityCustomizer webSecurityCustomizer() {
      return (web) -> web.ignoring().requestMatchers("/resources/**");
    }

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((requests) -> requests
              .anyRequest().hasRole("USER"));
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class DefaultFiltersConfigPermitAll {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      return http.build();
    }

  }

}
