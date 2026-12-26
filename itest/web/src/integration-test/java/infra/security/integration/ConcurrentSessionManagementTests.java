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
import infra.web.mock.MockSession;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;

import java.util.Collections;
import java.util.List;

import infra.security.core.context.SecurityContext;
import infra.security.core.session.SessionDestroyedEvent;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.CoreMatchers.containsString;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * @author Luke Taylor
 */
public class ConcurrentSessionManagementTests extends AbstractWebServerIntegrationTests {

  @Test
  public void maxConcurrentLoginsValueIsRespected() throws Exception {
    final MockSession session1 = new MockSession();
    final MockSession session2 = new MockSession();

    MockMvc mockMvc = createMockMvc("classpath:/spring/http-security-concurrency.xml",
            "classpath:/spring/in-memory-provider.xml", "classpath:/spring/testapp-servlet.xml");

    // @formatter:off
		mockMvc.perform(get("/secure/index").session(session1))
				.andExpect(status().is3xxRedirection());
		// @formatter:on

    MockHttpRequestBuilder login1 = login().session(session1);
    mockMvc.perform(login1).andExpect(authenticated().withUsername("jimi"));

    MockHttpRequestBuilder login2 = login().session(session2);
    // @formatter:off
		mockMvc.perform(login2)
				.andExpect(redirectedUrl("/login.jsp?login_error=true"));
		// @formatter:on
    Exception exception = (Exception) session2.getAttribute("INFRA_SECURITY_LAST_EXCEPTION");
    assertThat(exception).isNotNull();
    assertThat(exception.getMessage()).contains("Maximum sessions of 1 for this principal exceeded");

    // Now logout to kill first session
    // @formatter:off
		mockMvc.perform(post("/logout").with(csrf()))
				.andExpect(status().is3xxRedirection())
				.andDo((result) -> this.context.publishEvent(new SessionDestroyedEvent(session1) {
					@Override
					public List<SecurityContext> getSecurityContexts() {
						return Collections.emptyList();
					}

					@Override
					public String getId() {
						return session1.getId();
					}
				}));
		// @formatter:on

    // Try second session again
    login2 = login().session(session2);
    // @formatter:off
		mockMvc.perform(login2)
				.andExpect(authenticated().withUsername("jimi"));
		// @formatter:on

    // @formatter:off
		mockMvc.perform(get("/secure/index").session(session2))
				.andExpect(content().string(containsString("A Secure Page")));
		// @formatter:on
  }

  private MockHttpRequestBuilder login() {
    // @formatter:off
		return post("/login")
				.param("username", "jimi")
				.param("password", "jimispassword")
				.with(csrf());
		// @formatter:on
  }

}
