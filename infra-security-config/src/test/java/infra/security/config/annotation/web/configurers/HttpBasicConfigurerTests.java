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

package infra.security.config.annotation.web.configurers;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;

import infra.beans.BeansException;
import infra.beans.factory.InitializationBeanPostProcessor;
import infra.beans.factory.ObjectProvider;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.AuthenticationObservationContext;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.config.Customizer;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.SecurityContextChangedListenerConfig;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.observation.SecurityObservationSettings;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.AuthenticationException;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextChangedListener;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetails;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.AuthenticationEntryPoint;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.www.BasicAuthenticationFilter;
import infra.security.web.context.SecurityContextRepository;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;
import io.micrometer.observation.Observation;
import io.micrometer.observation.ObservationHandler;
import io.micrometer.observation.ObservationRegistry;
import io.micrometer.observation.ObservationTextPublisher;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.config.annotation.SecurityContextChangedListenerArgumentMatchers.setAuthentication;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.cookie;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link HttpBasicConfigurer}
 *
 * @author Rob Winch
 * @author Eleftheria Stein
 * @author Evgeniy Cheban
 */
@ExtendWith(InfraTestContextExtension.class)
public class HttpBasicConfigurerTests {

  public final InfraTestContext infra = new InfraTestContext(this).mockMvcWithDispatcherFilters();

  @Autowired
  MockMvc mvc;

  @Test
  public void configureWhenRegisteringObjectPostProcessorThenInvokedOnBasicAuthenticationFilter() {
    this.infra.register(ObjectPostProcessorConfig.class).autowire();
    verify(ObjectPostProcessorConfig.objectPostProcessor).postProcess(any(BasicAuthenticationFilter.class));
  }

  @Test
  public void httpBasicWhenUsingDefaultsInLambdaThenResponseIncludesBasicChallenge() throws Exception {
    this.infra.register(DefaultsLambdaEntryPointConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(get("/"))
				.andExpect(status().isUnauthorized())
				.andExpect(header().string("WWW-Authenticate", "Basic realm=\"Realm\", charset=\"UTF-8\""));
		// @formatter:on
  }

  // SEC-2198
  @Test
  public void httpBasicWhenUsingDefaultsThenResponseIncludesBasicChallenge() throws Exception {
    this.infra.register(DefaultsEntryPointConfig.class).autowire();
    // @formatter:off
		this.mvc.perform(get("/"))
				.andExpect(status().isUnauthorized())
				.andExpect(header().string("WWW-Authenticate", "Basic realm=\"Realm\", charset=\"UTF-8\""));
		// @formatter:on
  }

  @Test
  public void httpBasicWhenUsingCustomAuthenticationEntryPointThenResponseIncludesBasicChallenge() throws Exception {
    CustomAuthenticationEntryPointConfig.ENTRY_POINT = mock(AuthenticationEntryPoint.class);
    this.infra.register(CustomAuthenticationEntryPointConfig.class).autowire();
    this.mvc.perform(get("/"));
    verify(CustomAuthenticationEntryPointConfig.ENTRY_POINT).commence(any(ServerHttpExchange.class),
            any(AuthenticationException.class));
  }

  @Test
  public void httpBasicWhenInvokedTwiceThenUsesOriginalEntryPoint() throws Exception {
    this.infra.register(DuplicateDoesNotOverrideConfig.class).autowire();
    this.mvc.perform(get("/"));
    verify(DuplicateDoesNotOverrideConfig.ENTRY_POINT).commence(any(ServerHttpExchange.class),
            any(AuthenticationException.class));
  }

  // SEC-3019
  @Test
  public void httpBasicWhenRememberMeConfiguredThenSetsRememberMeCookie() throws Exception {
    this.infra.register(BasicUsesRememberMeConfig.class, Home.class).autowire();
    MockHttpRequestBuilder rememberMeRequest = get("/").with(httpBasic("user", "password"))
            .param("remember-me", "true");
    this.mvc.perform(rememberMeRequest).andExpect(status().isOk()).andExpect(cookie().exists("remember-me"));
  }

  @Test
  public void httpBasicWhenDefaultsThenAcceptsBasicCredentials() throws Exception {
    this.infra.register(HttpBasic.class, Users.class, Home.class).autowire();
    this.mvc.perform(get("/").with(httpBasic("user", "password")))
            .andExpect(status().isOk())
            .andExpect(content().string("user"));
  }

  @Test
  public void httpBasicWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    this.infra.register(HttpBasic.class, Users.class, Home.class, SecurityContextChangedListenerConfig.class)
            .autowire();
    this.mvc.perform(get("/").with(httpBasic("user", "password")))
            .andExpect(status().isOk())
            .andExpect(content().string("user"));
    SecurityContextChangedListener listener = this.infra.getContext()
            .getBean(SecurityContextChangedListener.class);
    verify(listener).securityContextChanged(setAuthentication(UsernamePasswordAuthenticationToken.class));
  }

  @Test
  public void httpBasicWhenUsingCustomSecurityContextRepositoryThenUses() throws Exception {
    this.infra.register(CustomSecurityContextRepositoryConfig.class, Users.class, Home.class).autowire();
    this.mvc.perform(get("/").with(httpBasic("user", "password")))
            .andExpect(status().isOk())
            .andExpect(content().string("user"));
    verify(CustomSecurityContextRepositoryConfig.SECURITY_CONTEXT_REPOSITORY)
            .saveContext(any(SecurityContext.class), any(ServerHttpExchange.class));
  }

  @Test
  public void httpBasicWhenObservationRegistryThenObserves() throws Exception {
    this.infra.register(HttpBasic.class, Users.class, Home.class, ObservationRegistryConfig.class).autowire();
    ObservationHandler<Observation.Context> handler = this.infra.getContext().getBean(ObservationHandler.class);
    this.mvc.perform(get("/").with(httpBasic("user", "password")))
            .andExpect(status().isOk())
            .andExpect(content().string("user"));
    ArgumentCaptor<Observation.Context> context = ArgumentCaptor.forClass(Observation.Context.class);
    verify(handler, atLeastOnce()).onStart(context.capture());
    assertThat(context.getAllValues()).anyMatch((c) -> c instanceof AuthenticationObservationContext);
    verify(handler, atLeastOnce()).onStop(context.capture());
    assertThat(context.getAllValues()).anyMatch((c) -> c instanceof AuthenticationObservationContext);
    this.mvc.perform(get("/").with(httpBasic("user", "wrong"))).andExpect(status().isUnauthorized());
    verify(handler).onError(context.capture());
    assertThat(context.getValue()).isInstanceOf(AuthenticationObservationContext.class);
  }

  @Test
  public void httpBasicWhenExcludeAuthenticationObservationsThenUnobserved() throws Exception {
    this.infra
            .register(HttpBasic.class, Users.class, Home.class, ObservationRegistryConfig.class,
                    SelectableObservationsConfig.class)
            .autowire();
    ObservationHandler<Observation.Context> handler = this.infra.getContext().getBean(ObservationHandler.class);
    this.mvc.perform(get("/").with(httpBasic("user", "password")))
            .andExpect(status().isOk())
            .andExpect(content().string("user"));
    ArgumentCaptor<Observation.Context> context = ArgumentCaptor.forClass(Observation.Context.class);
    verify(handler, atLeastOnce()).onStart(context.capture());
    assertThat(context.getAllValues()).noneMatch((c) -> c instanceof AuthenticationObservationContext);
    context = ArgumentCaptor.forClass(Observation.Context.class);
    verify(handler, atLeastOnce()).onStop(context.capture());
    assertThat(context.getAllValues()).noneMatch((c) -> c instanceof AuthenticationObservationContext);
    this.mvc.perform(get("/").with(httpBasic("user", "wrong"))).andExpect(status().isUnauthorized());
    verify(handler, never()).onError(any());
  }

  @Configuration
  @EnableWebSecurity
  static class ObjectPostProcessorConfig {

    static ObjectPostProcessor<Object> objectPostProcessor = spy(ReflectingObjectPostProcessor.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic(withDefaults());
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
  static class DefaultsLambdaEntryPointConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
						.anyRequest().authenticated()
				)
				.httpBasic(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class DefaultsEntryPointConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.httpBasic(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomAuthenticationEntryPointConfig {

    static AuthenticationEntryPoint ENTRY_POINT;

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.httpBasic((basic) -> basic
					.authenticationEntryPoint(ENTRY_POINT));
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class DuplicateDoesNotOverrideConfig {

    static AuthenticationEntryPoint ENTRY_POINT = mock(AuthenticationEntryPoint.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.httpBasic((basic) -> basic
					.authenticationEntryPoint(ENTRY_POINT))
				.httpBasic(withDefaults());
			// @formatter:on
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager();
    }

  }

  @EnableWebSecurity
  @Configuration
  static class BasicUsesRememberMeConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic(withDefaults())
				.rememberMe(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(
              // @formatter:off
					User.withDefaultPasswordEncoder()
							.username("user")
							.password("password")
							.roles("USER")
							.build()
					// @formatter:on
      );
    }

  }

  @Configuration
  @EnableWebSecurity
  static class HttpBasic {

    @Bean
    SecurityFilterChain web(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((authorize) -> authorize.anyRequest().authenticated())
              .httpBasic(Customizer.withDefaults());

      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomSecurityContextRepositoryConfig {

    static final SecurityContextRepository SECURITY_CONTEXT_REPOSITORY = mock(SecurityContextRepository.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.httpBasic((basic) -> basic
					.securityContextRepository(SECURITY_CONTEXT_REPOSITORY));
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  static class Users {

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(
              // @formatter:off
					User.withDefaultPasswordEncoder()
							.username("user")
							.password("password")
							.roles("USER")
							.build()
					// @formatter:on
      );
    }

  }

  @EnableWebMvc
  @RestController
  static class Home {

    @GetMapping("/")
    String home(@AuthenticationPrincipal UserDetails user) {
      return user.getUsername();
    }

  }

  @Configuration
  static class ObservationRegistryConfig {

    private final ObservationRegistry registry = ObservationRegistry.create();

    private final ObservationHandler<Observation.Context> handler = spy(new ObservationTextPublisher());

    @Bean
    ObservationRegistry observationRegistry() {
      return this.registry;
    }

    @Bean
    ObservationHandler<Observation.Context> observationHandler() {
      return this.handler;
    }

    @Bean
    ObservationRegistryPostProcessor observationRegistryPostProcessor(
            ObjectProvider<ObservationHandler<Observation.Context>> handler) {
      return new ObservationRegistryPostProcessor(handler);
    }

  }

  static class ObservationRegistryPostProcessor implements InitializationBeanPostProcessor {

    private final ObjectProvider<ObservationHandler<Observation.Context>> handler;

    ObservationRegistryPostProcessor(ObjectProvider<ObservationHandler<Observation.Context>> handler) {
      this.handler = handler;
    }

    @Override
    public Object postProcessAfterInitialization(Object bean, String beanName) throws BeansException {
      if (bean instanceof ObservationRegistry registry) {
        registry.observationConfig().observationHandler(this.handler.get());
      }
      return bean;
    }

  }

  @Configuration
  static class SelectableObservationsConfig {

    @Bean
    SecurityObservationSettings observabilityDefaults() {
      return SecurityObservationSettings.withDefaults().shouldObserveAuthentications(false).build();
    }

  }

}
