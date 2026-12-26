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
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.util.StopWatch;

import java.util.Arrays;
import java.util.List;

import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.core.context.SecurityContextHolder;
import infra.security.web.FilterChainProxy;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.session.Session;

/**
 * @author Luke Taylor
 */
@ContextConfiguration(locations = { "/filter-chain-performance-app-context.xml" })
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
    MockRequest request = new MockRequest();
    request.setSession(this.session);
    request.setServletPath(url);
    request.setMethod("GET");
    return request;
  }

  private void runWithStack(FilterChainProxy stack) throws Exception {
    for (int i = 0; i < N_INVOCATIONS; i++) {
      MockRequest request = createRequest("/somefile.html");
      stack.doFilter(request, new MockResponse(), new MockFilterChain());
      this.session = request.getSession();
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
