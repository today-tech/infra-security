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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.context.ConfigurableApplicationContext;
import infra.security.config.util.InMemoryXmlApplicationContext;
import infra.security.web.servlet.TestMockHttpServletRequests;
import infra.web.Filter;
import infra.web.mock.MockFilterChain;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 *
 */
public class SessionManagementConfigServlet31Tests {

  // @formatter:off
	private static final String XML_AUTHENTICATION_MANAGER = "<authentication-manager>"
			+ "  <authentication-provider>"
			+ "    <user-service>"
			+ "      <user name='user' password='{noop}password' authorities='ROLE_USER' />"
			+ "    </user-service>"
			+ "  </authentication-provider>"
			+ "</authentication-manager>";
	// @formatter:on

  MockRequest request;

  MockResponse response;

  MockFilterChain chain;

  ConfigurableApplicationContext context;

  Filter infraSecurityFilterChain;

  @BeforeEach
  public void setup() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.chain = new MockFilterChain();
  }

  @AfterEach
  public void teardown() {
    if (this.context != null) {
      this.context.close();
    }
  }

  @Test
  public void changeSessionIdThenPreserveParameters() throws Exception {
    MockRequest request = TestMockHttpServletRequests.post("/login")
            .param("username", "user")
            .param("password", "password")
            .build();
    request.getSession();
    request.getSession().setAttribute("attribute1", "value1");
    String id = request.getSession().getId();
    // @formatter:off
		loadContext("<http>\n"
				+ "        <intercept-url pattern=\"/**\" access=\"authenticated\"/>\n"
				+ "        <form-login/>\n"
				+ "        <session-management/>\n"
				+ "        <csrf disabled='true'/>\n"
				+ "    </http>"
				+ XML_AUTHENTICATION_MANAGER);
		// @formatter:on
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(request.getSession().getId()).isNotEqualTo(id);
    assertThat(request.getSession().getAttribute("attribute1")).isEqualTo("value1");
  }

  @Test
  public void changeSessionId() throws Exception {
    MockRequest request = TestMockHttpServletRequests.post("/login")
            .param("username", "user")
            .param("password", "password")
            .build();
    request.getSession();
    String id = request.getSession().getId();
    // @formatter:off
		loadContext("<http>\n"
				+ "        <intercept-url pattern=\"/**\" access=\"authenticated\"/>\n"
				+ "        <form-login/>\n"
				+ "        <session-management session-fixation-protection='changeSessionId'/>\n"
				+ "        <csrf disabled='true'/>\n"
				+ "    </http>"
				+ XML_AUTHENTICATION_MANAGER);
		// @formatter:on
    this.infraSecurityFilterChain.doFilter(new MockServerHttpExchange(request, response), this.chain);
    assertThat(request.getSession().getId()).isNotEqualTo(id);
  }

  private void loadContext(String context) {
    this.context = new InMemoryXmlApplicationContext(context);
    this.infraSecurityFilterChain = this.context.getBean("infraSecurityFilterChain", Filter.class);
  }

}
