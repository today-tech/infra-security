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

import org.apache.http.HttpHeaders;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.context.SecurityContextHolder;
import infra.security.test.context.annotation.SecurityTestExecutionListeners;
import infra.security.test.context.support.WithMockUser;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.web.ServerHttpExchange;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.mock.MockSession;
import jakarta.servlet.ServletException;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.cookie;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.CoreMatchers.containsString;

/**
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith({ InfraExtension.class, InfraTestContextExtension.class })
@SecurityTestExecutionListeners
public class SecurityContextHolderAwareRequestConfigTests {

  private static final String CONFIG_LOCATION_PREFIX = "classpath:infra/security/config/http/SecurityContextHolderAwareRequestConfigTests";

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  private MockMvc mvc;

  @Test
  public void servletLoginWhenUsingDefaultConfigurationThenUsesInfraSecurity() throws Exception {
    this.spring.configLocations(this.xml("Simple")).autowire();
    // @formatter:off
		this.mvc.perform(get("/good-login"))
				.andExpect(status().isOk())
				.andExpect(content().string("user"));
		// @formatter:on
  }

  @Test
  public void servletAuthenticateWhenUsingDefaultConfigurationThenUsesInfraSecurity() throws Exception {
    this.spring.configLocations(this.xml("Simple")).autowire();
    // @formatter:off
		this.mvc.perform(get("/authenticate"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login"));
		// @formatter:on
  }

  @Test
  public void servletLogoutWhenUsingDefaultConfigurationThenUsesInfraSecurity() throws Exception {
    this.spring.configLocations(this.xml("Simple")).autowire();
    MvcResult result = this.mvc.perform(get("/good-login")).andReturn();
    MockSession session = (MockSession) result.getRequest().getSession(false);
    assertThat(session).isNotNull();
    // @formatter:off
		result = this.mvc.perform(get("/do-logout").session(session))
				.andExpect(status().isOk())
				.andExpect(content().string(""))
				.andReturn();
		// @formatter:on
    session = (MockSession) result.getRequest().getSession(false);
    assertThat(session).isNull();
  }

  @Test
  public void servletAuthenticateWhenUsingHttpBasicThenUsesInfraSecurity() throws Exception {
    this.spring.configLocations(this.xml("HttpBasic")).autowire();
    // @formatter:off
		this.mvc.perform(get("/authenticate"))
				.andExpect(status().isUnauthorized())
				.andExpect(header().string(HttpHeaders.WWW_AUTHENTICATE, containsString("discworld")));
		// @formatter:on
  }

  @Test
  public void servletAuthenticateWhenUsingFormLoginThenUsesInfraSecurity() throws Exception {
    this.spring.configLocations(this.xml("FormLogin")).autowire();
    // @formatter:off
		this.mvc.perform(get("/authenticate"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login"));
		// @formatter:on
  }

  @Test
  public void servletLoginWhenUsingMultipleHttpConfigsThenUsesInfraSecurity() throws Exception {
    this.spring.configLocations(this.xml("MultiHttp")).autowire();
    // @formatter:off
		this.mvc.perform(get("/good-login"))
				.andExpect(status().isOk())
				.andExpect(content().string("user"));
		this.mvc.perform(get("/v2/good-login"))
				.andExpect(status().isOk())
				.andExpect(content().string("user2"));
		// @formatter:on
  }

  @Test
  public void servletAuthenticateWhenUsingMultipleHttpConfigsThenUsesInfraSecurity() throws Exception {
    this.spring.configLocations(this.xml("MultiHttp")).autowire();
    // @formatter:off
		this.mvc.perform(get("/authenticate"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login"));
		this.mvc.perform(get("/v2/authenticate"))
				.andExpect(status().isFound())
				.andExpect(redirectedUrl("/login2"));
		// @formatter:on
  }

  @Test
  public void servletLogoutWhenUsingMultipleHttpConfigsThenUsesInfraSecurity() throws Exception {
    this.spring.configLocations(this.xml("MultiHttp")).autowire();
    MvcResult result = this.mvc.perform(get("/good-login")).andReturn();
    MockSession session = (MockSession) result.getRequest().getSession(false);
    assertThat(session).isNotNull();
    // @formatter:off
		result = this.mvc.perform(get("/do-logout").session(session))
				.andExpect(status().isOk())
				.andExpect(content().string(""))
				.andReturn();
		// @formatter:on
    session = (MockSession) result.getRequest().getSession(false);
    assertThat(session).isNotNull();
    // @formatter:off
		result = this.mvc.perform(get("/v2/good-login"))
				.andReturn();
		// @formatter:on
    session = (MockSession) result.getRequest().getSession(false);
    assertThat(session).isNotNull();
    // @formatter:off
		result = this.mvc.perform(get("/v2/do-logout").session(session))
				.andExpect(status().isOk())
				.andExpect(content().string(""))
				.andReturn();
		// @formatter:on
    session = (MockSession) result.getRequest().getSession(false);
    assertThat(session).isNull();
  }

  @Test
  public void servletLogoutWhenUsingCustomLogoutThenUsesInfraSecurity() throws Exception {
    this.spring.configLocations(this.xml("Logout")).autowire();
    this.mvc.perform(get("/authenticate")).andExpect(status().isFound()).andExpect(redirectedUrl("/signin"));
    // @formatter:off
		MvcResult result = this.mvc.perform(get("/good-login"))
				.andReturn();
		// @formatter:on
    MockSession session = (MockSession) result.getRequest().getSession(false);
    assertThat(session).isNotNull();
    // @formatter:off
		result = this.mvc.perform(get("/do-logout").session(session))
				.andExpect(status().isOk())
				.andExpect(content().string(""))
				.andExpect(cookie().maxAge("JSESSIONID", 0))
				.andReturn();
		// @formatter:on
    session = (MockSession) result.getRequest().getSession(false);
    assertThat(session).isNotNull();
  }

  /**
   * SEC-2926: Role Prefix is set
   */
  @Test
  @WithMockUser
  public void servletIsUserInRoleWhenUsingDefaultConfigThenRoleIsSet() throws Exception {
    this.spring.configLocations(this.xml("Simple")).autowire();
    // @formatter:off
		this.mvc.perform(get("/role"))
				.andExpect(content().string("true"));
		// @formatter:on
  }

  private String xml(String configName) {
    return CONFIG_LOCATION_PREFIX + "-" + configName + ".xml";
  }

  @RestController
  public static class ServletAuthenticatedController {

    @GetMapping("/v2/good-login")
    public String v2Login(ServerHttpExchange request) throws ServletException {
      return this.principal();
    }

    @GetMapping("/good-login")
    public String login(ServerHttpExchange request) throws ServletException {
      return this.principal();
    }

    @GetMapping("/v2/authenticate")
    public String v2Authenticate(ServerHttpExchange request)
            throws Exception {
      return this.authenticate(request);
    }

    @GetMapping("/authenticate")
    public String authenticate(ServerHttpExchange request)
            throws Exception {
      return this.principal();
    }

    @GetMapping("/v2/do-logout")
    public String v2Logout(ServerHttpExchange request) throws ServletException {
      return this.logout(request);
    }

    @GetMapping("/do-logout")
    public String logout(ServerHttpExchange request) throws ServletException {
      return this.principal();
    }

    @GetMapping("/role")
    public String role(ServerHttpExchange request) {
      return String.valueOf(false);
    }

    private String principal() {
      if (SecurityContextHolder.getContext().getAuthentication() != null) {
        return SecurityContextHolder.getContext().getAuthentication().getName();
      }
      return null;
    }

  }

}
