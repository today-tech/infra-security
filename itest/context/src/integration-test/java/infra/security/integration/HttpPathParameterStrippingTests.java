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
import infra.http.HttpStatus;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.context.SecurityContextHolder;
import infra.security.web.FilterChainProxy;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.session.Session;

import static org.assertj.core.api.Assertions.assertThat;

@ContextConfiguration(locations = { "/http-path-param-stripping-app-context.xml" })
@ExtendWith(InfraExtension.class)
public class HttpPathParameterStrippingTests {

  @Autowired
  private FilterChainProxy fcp;

  @Test
  public void securedFilterChainCannotBeBypassedByAddingPathParameters() throws Exception {
    MockRequest request = new MockRequest();
    request.setPathInfo("/secured;x=y/admin.html");
    request.setSession(createAuthenticatedSession("ROLE_USER"));
    MockResponse response = new MockResponse();
    this.fcp.doFilter(request, response, new MockFilterChain());
    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
  }

  @Test
  public void adminFilePatternCannotBeBypassedByAddingPathParameters() throws Exception {
    MockRequest request = new MockRequest();
    request.setServletPath("/secured/admin.html;x=user.html");
    request.setSession(createAuthenticatedSession("ROLE_USER"));
    MockResponse response = new MockResponse();
    this.fcp.doFilter(request, response, new MockFilterChain());
    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
  }

  @Test
  public void adminFilePatternCannotBeBypassedByAddingPathParametersWithPathInfo() throws Exception {
    MockRequest request = new MockRequest();
    request.setServletPath("/secured");
    request.setPathInfo("/admin.html;x=user.html");
    request.setSession(createAuthenticatedSession("ROLE_USER"));
    MockResponse response = new MockResponse();
    this.fcp.doFilter(request, response, new MockFilterChain());
    assertThat(response.getStatus()).isEqualTo(HttpStatus.BAD_REQUEST.value());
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
