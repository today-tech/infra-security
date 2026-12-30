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

package infra.security.performance;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.annotation.Qualifier;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockSession;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.util.StopWatch;

import java.util.Arrays;
import java.util.List;

import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.ProviderManager;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.authentication.dao.DaoAuthenticationProvider;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.userdetails.User;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.DefaultSecurityFilterChain;
import infra.security.web.FilterChainProxy;
import infra.security.web.access.ExceptionTranslationFilter;
import infra.security.web.access.intercept.AuthorizationFilter;
import infra.security.web.access.intercept.RequestMatcherDelegatingAuthorizationManager;
import infra.security.web.authentication.Http403ForbiddenEntryPoint;
import infra.security.web.authentication.UsernamePasswordAuthenticationFilter;
import infra.security.web.authentication.logout.LogoutFilter;
import infra.security.web.authentication.logout.SecurityContextLogoutHandler;
import infra.security.web.authentication.preauth.RequestHeaderAuthenticationFilter;
import infra.security.web.authentication.www.BasicAuthenticationFilter;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.session.Session;

import static infra.security.web.util.matcher.PathPatternRequestMatcher.pathPattern;

/**
 * @author Luke Taylor
 */
@ContextConfiguration(classes = FilterChainPerformanceTests.Config.class)
@ExtendWith(InfraExtension.class)
public class FilterChainPerformanceTests {

  // Adjust as required
  private static final int N_INVOCATIONS = 1; // 1000

  private static final int N_AUTHORITIES = 2; // 200

  private static StopWatch sw = new StopWatch("Filter Chain Performance Tests");

  private final UsernamePasswordAuthenticationToken user = UsernamePasswordAuthenticationToken.authenticated("bob",
          "bobspassword", createRoles(N_AUTHORITIES));

  private Session session;

  @Autowired
  @Qualifier("fcpMinimalStack")
  private FilterChainProxy minimalStack;

  @Autowired
  @Qualifier("fcpFullStack")
  private FilterChainProxy fullStack;

  @Configuration(proxyBeanMethods = false)
  static class Config {

    @Bean
    AuthenticationManager authenticationManager() {
      var users = new InMemoryUserDetailsManager(User.withUsername("bob")
              .password("{noop}bobspassword").roles("0", "1").build());
      return new ProviderManager(new DaoAuthenticationProvider(users));
    }

    @Bean
    FilterChainProxy fcpMinimalStack(AuthenticationManager manager) {
      return new FilterChainProxy(new DefaultSecurityFilterChain(AnyRequestMatcher.INSTANCE,
              new SecurityContextHolderFilter(new HttpSessionSecurityContextRepository()), preAuth(manager),
              new ExceptionTranslationFilter(new Http403ForbiddenEntryPoint()), authorization()));
    }

    @Bean
    FilterChainProxy fcpFullStack(AuthenticationManager manager) {
      return new FilterChainProxy(new DefaultSecurityFilterChain(AnyRequestMatcher.INSTANCE,
              new SecurityContextHolderFilter(new HttpSessionSecurityContextRepository()), preAuth(manager),
              new UsernamePasswordAuthenticationFilter(manager), new BasicAuthenticationFilter(manager),
              new LogoutFilter("/", new SecurityContextLogoutHandler()),
              new ExceptionTranslationFilter(new Http403ForbiddenEntryPoint()), authorization()));
    }

    private RequestHeaderAuthenticationFilter preAuth(AuthenticationManager manager) {
      RequestHeaderAuthenticationFilter filter = new RequestHeaderAuthenticationFilter();
      filter.setAuthenticationManager(manager);
      filter.setExceptionIfHeaderMissing(false);
      return filter;
    }

    private AuthorizationFilter authorization() {
      return new AuthorizationFilter(RequestMatcherDelegatingAuthorizationManager.builder()
              .requestMatchers(pathPattern("/secure/extreme/**")).hasRole("2")
              .requestMatchers(pathPattern("/secure/**")).hasRole("1")
              .anyRequest().hasRole("0").build());
    }

  }

  @BeforeEach
  public void createAuthenticatedSession() {
    this.session = new MockSession();
    SecurityContextHolder.getContext().setAuthentication(this.user);
    this.session.setAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY,
            SecurityContextHolder.getContext());
    SecurityContextHolder.clearContext();
  }

  @AfterEach
  public void clearContext() {
    SecurityContextHolder.clearContext();
  }

  @AfterAll
  public static void dumpStopWatch() {
    System.out.println(sw.prettyPrint());
  }

  private MockRequest createRequest(String url) {
    MockRequest request = new MockRequest("GET", url);
    request.setSession(this.session);
    return request;
  }

  private void runWithStack(FilterChainProxy stack) throws Exception {
    for (int i = 0; i < N_INVOCATIONS; i++) {
      MockRequest request = createRequest("/somefile.html");
      MockServerHttpExchange exchange = new MockServerHttpExchange(request);
      stack.doFilter(exchange, new MockFilterChain());
      this.session = exchange.getSession();
    }
  }

  @Test
  public void minimalStackInvocation() throws Exception {
    sw.start("Run with Minimal Filter Stack");
    runWithStack(this.minimalStack);
    sw.stop();
  }

  @Test
  public void fullStackInvocation() throws Exception {
    sw.start("Run with Full Filter Stack");
    runWithStack(this.fullStack);
    sw.stop();
  }

  /**
   * Creates data from 1 to N_AUTHORITIES in steps of 10, performing N_INVOCATIONS for
   * each
   */
  @Test
  public void provideDataOnScalingWithNumberOfAuthoritiesUserHas() throws Exception {
    StopWatch sw = new StopWatch("Scaling with nAuthorities");
    for (int user = 0; user < N_AUTHORITIES / 10; user++) {
      int nAuthorities = (user != 0) ? user * 10 : 1;
      SecurityContextHolder.getContext()
              .setAuthentication(UsernamePasswordAuthenticationToken.authenticated("bob", "bobspassword",
                      createRoles(nAuthorities)));
      this.session.setAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY,
              SecurityContextHolder.getContext());
      SecurityContextHolder.clearContext();
      sw.start(nAuthorities + " authorities");
      runWithStack(this.minimalStack);
      System.out.println(sw.shortSummary());
      sw.stop();
    }
    System.out.println(sw.prettyPrint());
  }

  private List<GrantedAuthority> createRoles(int howMany) {
    // This is always the worst case scenario - the required role is ROLE_1, but they
    // are created in reverse order
    GrantedAuthority[] roles = new GrantedAuthority[howMany];

    for (int i = howMany - 1; i >= 0; i--) {
      roles[i] = new SimpleGrantedAuthority("ROLE_" + i);
    }

    return Arrays.asList(roles);
  }

}
