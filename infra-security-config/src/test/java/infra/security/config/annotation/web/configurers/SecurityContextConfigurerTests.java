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

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.TestDeferredSecurityContext;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.builders.TestHttpSecurities;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.context.SecurityContext;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.FilterChainProxy;
import infra.security.web.SecurityFilterChain;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.NullSecurityContextRepository;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.context.request.async.WebAsyncManagerIntegrationFilter;
import infra.session.Session;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.web.Filter;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockSession;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestBuilders.formLogin;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link SecurityContextConfigurer}
 *
 * @author Rob Winch
 * @author Eleftheria Stein
 */
@ExtendWith(InfraTestContextExtension.class)
public class SecurityContextConfigurerTests {

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnSecurityContextPersistenceFilter() {
    this.infra.register(ObjectPostProcessorConfig.class).autowire();
    verify(ObjectPostProcessorConfig.objectPostProcessor).postProcess(any(SecurityContextHolderFilter.class));
  }

  @Test
  public void securityContextWhenInvokedTwiceThenUsesOriginalSecurityContextRepository() throws Exception {
    this.infra.register(DuplicateDoesNotOverrideConfig.class).autowire();
    given(DuplicateDoesNotOverrideConfig.SCR.loadDeferredContext(any(ServerHttpExchange.class)))
            .willReturn(new TestDeferredSecurityContext(mock(SecurityContext.class), false));
    this.mvc.perform(get("/"));
    verify(DuplicateDoesNotOverrideConfig.SCR).loadDeferredContext(any(ServerHttpExchange.class));
  }

  // SEC-2932
  @Test
  public void securityContextWhenSecurityContextRepositoryNotConfiguredThenDoesNotThrowException() throws Exception {
    this.infra.register(SecurityContextRepositoryDefaultsSecurityContextRepositoryConfig.class).autowire();
    this.mvc.perform(get("/"));
  }

  @Test
  public void requestWhenSecurityContextWithDefaultsInLambdaThenSessionIsCreated() throws Exception {
    this.infra.register(SecurityContextWithDefaultsInLambdaConfig.class).autowire();
    MvcResult mvcResult = this.mvc.perform(formLogin()).andReturn();
    Session session = mvcResult.getRequest().getSession(false);
    assertThat(session).isNotNull();
  }

  @Test
  public void requestWhenSecurityContextDisabledInLambdaThenContextNotSavedInSession() throws Exception {
    this.infra.register(SecurityContextDisabledInLambdaConfig.class).autowire();
    MvcResult mvcResult = this.mvc.perform(formLogin()).andReturn();
    Session session = mvcResult.getRequest().getSession(false);
    assertThat(session).isNull();
  }

  @Test
  public void requestWhenNullSecurityContextRepositoryInLambdaThenContextNotSavedInSession() throws Exception {
    this.infra.register(NullSecurityContextRepositoryInLambdaConfig.class).autowire();
    MvcResult mvcResult = this.mvc.perform(formLogin()).andReturn();
    Session session = mvcResult.getRequest().getSession(false);
    assertThat(session).isNull();
  }

  @Test
  public void loginPageWhenUsingNullSecurityContextRepositoryThenFormActionOmitsSessionId() throws Exception {
    this.infra.register(NullSecurityContextRepositoryInLambdaConfig.class).autowire();
    MvcResult result = this.mvc.perform(get("/login").session(new MockSession()))
            .andExpect(status().isOk())
            .andReturn();
    assertThat(result.getResponse().getContentAsString()).contains("action=\"/login\"");
  }

  @Test
  public void requireExplicitSave() throws Exception {
    HttpSessionSecurityContextRepository repository = new HttpSessionSecurityContextRepository();
    InfraTestContext testContext = this.infra.register(RequireExplicitSaveConfig.class);
    testContext.autowire();
    FilterChainProxy filterChainProxy = testContext.getContext().getBean(FilterChainProxy.class);
    // @formatter:off
		List<Class<? extends Filter>> filterTypes = filterChainProxy.getFilters("/")
				.stream()
				.map(Filter::getClass)
				.collect(Collectors.toList());
		assertThat(filterTypes)
				.contains(SecurityContextHolderFilter.class);
		// @formatter:on
    MvcResult mvcResult = this.mvc.perform(formLogin()).andReturn();
    SecurityContext securityContext = repository
            .loadContext(new MockServerHttpExchange(mvcResult.getRequest(), mvcResult.getResponse()));
    assertThat(securityContext.getAuthentication()).isNotNull();
  }

  @Configuration(proxyBeanMethods = false)
  @EnableWebSecurity
  static class ObjectPostProcessorConfig {

    static ObjectPostProcessor<Object> objectPostProcessor = spy(ReflectingObjectPostProcessor.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityContext(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    static ObjectPostProcessor<Object> objectPostProcessor() {
      return objectPostProcessor;
    }

  }

  static class ReflectingObjectPostProcessor implements ObjectPostProcessor<Object> {

    @Override
    public <O> O postProcess(O object) {
      return object;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class DuplicateDoesNotOverrideConfig {

    static SecurityContextRepository SCR = mock(SecurityContextRepository.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.securityContext((context) -> context
					.securityContextRepository(SCR))
				.securityContext(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityContextRepositoryDefaultsSecurityContextRepositoryConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      TestHttpSecurities.disableDefaults(http);
      // @formatter:off
			http
				.addFilter(new WebAsyncManagerIntegrationFilter())
				.anonymous(withDefaults())
				.securityContext(withDefaults())
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().permitAll())
				.httpBasic(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityContextWithDefaultsInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.securityContext(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SecurityContextDisabledInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.formLogin(withDefaults())
				.securityContext(AbstractHttpConfigurer::disable);
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class NullSecurityContextRepositoryInLambdaConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
					.formLogin(withDefaults())
					.securityContext((securityContext) -> securityContext
									.securityContextRepository(new NullSecurityContextRepository())
					);
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RequireExplicitSaveConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.formLogin(withDefaults())
              .securityContext((securityContext) -> {

              });
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
    }

  }

}
