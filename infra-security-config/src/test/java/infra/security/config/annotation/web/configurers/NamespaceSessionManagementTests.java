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

import java.time.Duration;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationListener;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.config.Customizer;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.session.SessionInformation;
import infra.security.core.session.SessionRegistry;
import infra.security.core.session.SessionRegistryImpl;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.security.web.authentication.session.NullAuthenticatedSessionStrategy;
import infra.security.web.authentication.session.SessionAuthenticationException;
import infra.security.web.authentication.session.SessionAuthenticationStrategy;
import infra.security.web.authentication.session.SessionFixationProtectionEvent;
import infra.security.web.session.InvalidSessionStrategy;
import infra.session.Session;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.mock.MockSession;

import static infra.security.config.Customizer.withDefaults;
import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.httpBasic;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.BDDMockito.willThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class NamespaceSessionManagementTests {

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void authenticateWhenDefaultSessionManagementThenMatchesNamespace() throws Exception {
    this.infra.register(SessionManagementConfig.class, BasicController.class, UserDetailsServiceConfig.class)
            .autowire();
    MockSession session = new MockSession();
    String sessionId = session.getId();
    MockHttpRequestBuilder request = get("/auth").session(session).with(httpBasic("user", "password"));
    MvcResult result = this.mvc.perform(request)
            .andExpect(status().isOk())
            .andExpect(content().string("user"))
            .andReturn();
    Session authenticatedSession = result.getExchange().getSession(false);
    assertThat(authenticatedSession).isNotNull();
    assertThat(authenticatedSession.getId()).isNotEqualTo(sessionId);
  }

  @Test
  public void authenticateWhenUsingInvalidSessionUrlThenMatchesNamespace() throws Exception {
    this.infra.register(CustomSessionManagementConfig.class).autowire();
    this.mvc.perform(get("/auth").session(expiredSession())).andExpect(redirectedUrl("/invalid-session"));
  }

  @Test
  public void authenticateWhenUsingExpiredUrlThenMatchesNamespace() throws Exception {
    this.infra.register(CustomSessionManagementConfig.class).autowire();
    MockSession session = new MockSession();
    SessionInformation sessionInformation = new SessionInformation(new Object(), session.getId(), new Date(0));
    sessionInformation.expireNow();
    SessionRegistry sessionRegistry = this.infra.getContext().getBean(SessionRegistry.class);
    given(sessionRegistry.getSessionInformation(session.getId())).willReturn(sessionInformation);
    this.mvc.perform(get("/auth").session(session)).andExpect(redirectedUrl("/expired-session"));
  }

  @Test
  public void authenticateWhenUsingMaxSessionsThenMatchesNamespace() throws Exception {
    this.infra.register(CustomSessionManagementConfig.class, BasicController.class, UserDetailsServiceConfig.class)
            .autowire();
    this.mvc.perform(get("/auth").with(httpBasic("user", "password"))).andExpect(status().isOk());
    this.mvc.perform(get("/auth").with(httpBasic("user", "password")))
            .andExpect(redirectedUrl("/session-auth-error"));
  }

  @Test
  public void authenticateWhenUsingFailureUrlThenMatchesNamespace() throws Exception {
    this.infra.register(CustomSessionManagementConfig.class, BasicController.class, UserDetailsServiceConfig.class)
            .autowire();
    MockSession session = spy(new MockSession());
    willThrow(SessionAuthenticationException.class).given(session).changeSessionId();
    this.mvc.perform(get("/auth").session(session).with(httpBasic("user", "password")))
            .andExpect(redirectedUrl("/session-auth-error"));
    verify(session).changeSessionId();
  }

  @Test
  public void authenticateWhenUsingSessionRegistryThenMatchesNamespace() throws Exception {
    this.infra.register(CustomSessionManagementConfig.class, BasicController.class, UserDetailsServiceConfig.class)
            .autowire();
    SessionRegistry sessionRegistry = this.infra.getContext().getBean(SessionRegistry.class);
    MockHttpRequestBuilder request = get("/auth").with(httpBasic("user", "password"));
    this.mvc.perform(request).andExpect(status().isOk());
    verify(sessionRegistry).registerNewSession(any(String.class), any(Object.class));
  }

  // gh-3371
  @Test
  public void authenticateWhenUsingCustomInvalidSessionStrategyThenMatchesNamespace() throws Exception {
    this.infra.register(InvalidSessionStrategyConfig.class).autowire();
    this.mvc.perform(get("/auth").session(expiredSession())).andExpect(status().isOk());
    verifyBean(InvalidSessionStrategy.class).onInvalidSessionDetected(any(ServerHttpExchange.class));
  }

  @Test
  public void authenticateWhenUsingCustomSessionAuthenticationStrategyThenMatchesNamespace() throws Exception {
    this.infra.register(RefsSessionManagementConfig.class, BasicController.class, UserDetailsServiceConfig.class)
            .autowire();
    MockHttpRequestBuilder request = get("/auth").with(httpBasic("user", "password"));
    this.mvc.perform(request).andExpect(status().isOk());
    verifyBean(SessionAuthenticationStrategy.class).onAuthentication(any(Authentication.class),
            any(ServerHttpExchange.class));
  }

  @Test
  public void authenticateWhenNoSessionFixationProtectionThenMatchesNamespace() throws Exception {
    this.infra
            .register(SFPNoneSessionManagementConfig.class, BasicController.class, UserDetailsServiceConfig.class)
            .autowire();
    MockSession givenSession = new MockSession();
    String givenSessionId = givenSession.getId();
    // @formatter:off
		MockHttpRequestBuilder request = get("/auth")
				.session(givenSession)
				.with(httpBasic("user", "password"));
		Session resultingSession = this.mvc.perform(request)
				.andExpect(status().isOk())
				.andReturn()
				.getExchange()
				.getSession(false);
		// @formatter:on
    assertThat(givenSessionId).isEqualTo(resultingSession.getId());
  }

  @Test
  public void authenticateWhenMigrateSessionFixationProtectionThenMatchesNamespace() throws Exception {
    this.infra
            .register(SFPMigrateSessionManagementConfig.class, BasicController.class, UserDetailsServiceConfig.class)
            .autowire();
    MockSession givenSession = new MockSession();
    String givenSessionId = givenSession.getId();
    givenSession.setAttribute("name", "value");
    // @formatter:off
		Session resultingSession = this.mvc.perform(get("/auth")
				.session(givenSession)
				.with(httpBasic("user", "password")))
				.andExpect(status().isOk())
				.andReturn()
				.getExchange()
				.getSession(false);
		// @formatter:on
    assertThat(givenSessionId).isNotEqualTo(resultingSession.getId());
    assertThat(resultingSession.getAttribute("name")).isEqualTo("value");
  }

  // SEC-2913
  @Test
  public void authenticateWhenUsingSessionFixationProtectionThenUsesNonNullEventPublisher() throws Exception {
    this.infra.register(SFPPostProcessedConfig.class, UserDetailsServiceConfig.class).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = get("/auth")
				.session(new MockSession())
				.with(httpBasic("user", "password"));
		// @formatter:on
    this.mvc.perform(request).andExpect(status().isNotFound());
    verifyBean(MockEventListener.class).onApplicationEvent(any(SessionFixationProtectionEvent.class));
  }

  @Test
  public void authenticateWhenNewSessionFixationProtectionThenMatchesNamespace() throws Exception {
    this.infra.register(SFPNewSessionSessionManagementConfig.class, UserDetailsServiceConfig.class).autowire();
    MockSession givenSession = new MockSession();
    String givenSessionId = givenSession.getId();
    givenSession.setAttribute("name", "value");
    MockHttpRequestBuilder request = get("/auth").session(givenSession).with(httpBasic("user", "password"));
    // @formatter:off
		Session resultingSession = this.mvc.perform(request)
				.andExpect(status().isNotFound())
				.andReturn()
				.getExchange()
				.getSession(false);
		// @formatter:on
    assertThat(givenSessionId).isNotEqualTo(resultingSession.getId());
    assertThat(resultingSession.getAttribute("name")).isNull();
  }

  private static MockSession expiredSession() {
    MockSession session = new MockSession();
    session.setMaxIdleTime(Duration.ZERO);
    return session;
  }

  private <T> T verifyBean(Class<T> clazz) {
    return verify(this.infra.getContext().getBean(clazz));
  }

  @Configuration
  @EnableWebSecurity
  static class SessionManagementConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((authorize) -> authorize
					.anyRequest().authenticated()
				)
				.sessionManagement((sessions) -> sessions
					.requireExplicitAuthenticationStrategy(false)
				)
				.httpBasic(Customizer.withDefaults());
			// @formatter:on
      return http.build();
    }

  }

  @Configuration
  @EnableWebSecurity
  static class CustomSessionManagementConfig {

    SessionRegistry sessionRegistry = spy(SessionRegistryImpl.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.authorizeHttpRequests((requests) -> requests
					.anyRequest().authenticated())
				.httpBasic(withDefaults())
				.sessionManagement((management) -> management
					.invalidSessionUrl("/invalid-session")
					.sessionAuthenticationErrorUrl("/session-auth-error")
					.maximumSessions(1)
					.maxSessionsPreventsLogin(true)
					.expiredUrl("/expired-session")
					.sessionRegistry(sessionRegistry()));
			return http.build();
			// @formatter:on
    }

    @Bean
    SessionRegistry sessionRegistry() {
      return this.sessionRegistry;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class InvalidSessionStrategyConfig {

    InvalidSessionStrategy invalidSessionStrategy = mock(InvalidSessionStrategy.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((management) -> management
					.invalidSessionStrategy(invalidSessionStrategy()));
			return http.build();
			// @formatter:on
    }

    @Bean
    InvalidSessionStrategy invalidSessionStrategy() {
      return this.invalidSessionStrategy;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class RefsSessionManagementConfig {

    SessionAuthenticationStrategy sessionAuthenticationStrategy = mock(SessionAuthenticationStrategy.class);

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((management) -> management
					.sessionAuthenticationStrategy(sessionAuthenticationStrategy()))
				.httpBasic(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    SessionAuthenticationStrategy sessionAuthenticationStrategy() {
      return this.sessionAuthenticationStrategy;
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SFPNoneSessionManagementConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((management) -> management
					.sessionAuthenticationStrategy(new NullAuthenticatedSessionStrategy()))
				.httpBasic(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SFPMigrateSessionManagementConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((management) -> management
					.requireExplicitAuthenticationStrategy(false))
				.httpBasic(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SFPPostProcessedConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((sessions) -> sessions
						.requireExplicitAuthenticationStrategy(false)
				)
				.httpBasic(withDefaults());
			return http.build();
			// @formatter:on
    }

    @Bean
    MockEventListener eventListener() {
      return spy(new MockEventListener());
    }

  }

  @Configuration
  @EnableWebSecurity
  static class SFPNewSessionSessionManagementConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      // @formatter:off
			http
				.sessionManagement((sessions) -> sessions
						.sessionFixation().newSession()
						.requireExplicitAuthenticationStrategy(false)
				)
				.httpBasic(withDefaults());
			return http.build();
			// @formatter:on
    }

  }

  static class MockEventListener implements ApplicationListener<SessionFixationProtectionEvent> {

    List<SessionFixationProtectionEvent> events = new ArrayList<>();

    @Override
    public void onApplicationEvent(SessionFixationProtectionEvent event) {
      this.events.add(event);
    }

  }

  @Configuration
  static class UserDetailsServiceConfig {

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(
              // @formatter:off
					User.withDefaultPasswordEncoder()
							.username("user")
							.password("password")
							.roles("USER")
							.build());
					// @formatter:on
    }

  }

  @RestController
  static class BasicController {

    @GetMapping("/")
    String ok() {
      return "ok";
    }

    @GetMapping("/auth")
    String auth() {
      return SecurityContextHolder.getContext().getAuthentication().getName();
    }

  }

}
