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

package infra.security.integration;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.web.mock.MockRequest;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.context.SecurityContextHolder;
import infra.security.web.FilterChainProxy;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.servlet.TestMockHttpServletRequests;
import infra.session.Session;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import static org.assertj.core.api.Assertions.assertThat;

@ContextConfiguration(locations = { "/http-extra-fsi-app-context.xml" })
@ExtendWith(InfraExtension.class)
public class HttpNamespaceWithMultipleInterceptorsTests {

  @Autowired
  private FilterChainProxy fcp;

  @Test
  public void requestThatIsMatchedByDefaultInterceptorIsAllowed() throws Exception {
    MockRequest request = TestMockHttpServletRequests.get("/somefile.html").build();
    request.setSession(createAuthenticatedSession("ROLE_0", "ROLE_1", "ROLE_2"));
    MockResponse response = new MockResponse();
    this.fcp.doFilter(request, response, new MockFilterChain());
    assertThat(response.getStatus()).isEqualTo(200);
  }

  @Test
  public void securedUrlAccessIsRejectedWithoutRequiredRole() throws Exception {
    MockRequest request = TestMockHttpServletRequests.get("/secure/somefile.html").build();
    request.setSession(createAuthenticatedSession("ROLE_0"));
    MockResponse response = new MockResponse();
    this.fcp.doFilter(request, response, new MockFilterChain());
    assertThat(response.getStatus()).isEqualTo(403);
  }

  public Session createAuthenticatedSession(String... roles) {
    MockSession session = new MockSession();
    SecurityContextHolder.getContext()
            .setAuthentication(new TestingAuthenticationToken("bob", "bobspassword", roles));
    session.setAttribute(HttpSessionSecurityContextRepository.INFRA_SECURITY_CONTEXT_KEY,
            SecurityContextHolder.getContext());
    SecurityContextHolder.clearContext();
    return session;
  }

}
