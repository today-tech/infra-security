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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.util.Collections;

import infra.beans.FatalBeanException;
import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.parsing.BeanDefinitionParsingException;
import infra.jdbc.core.JdbcTemplate;
import infra.security.TestDataSource;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.web.authentication.rememberme.AbstractRememberMeServices;
import infra.security.web.authentication.rememberme.JdbcTokenRepositoryImpl;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.ResultActions;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.mock.api.Cookie;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.cookie;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.verify;

/**
 * @author Luke Taylor
 * @author Rob Winch
 * @author Oliver Becker
 */
@ExtendWith(InfraTestContextExtension.class)
public class RememberMeConfigTests {

  private static final String CONFIG_LOCATION_PREFIX = "classpath:infra/security/config/http/RememberMeConfigTests";

  @Autowired
  MockMvc mvc;

  public final InfraTestContext spring = new InfraTestContext(this);

  @Test
  public void requestWithRememberMeWhenUsingCustomTokenRepositoryThenAutomaticallyReauthenticates() throws Exception {
    this.spring.configLocations(xml("WithTokenRepository")).autowire();
    // @formatter:off
		MvcResult result = rememberAuthentication("user", "password")
				.andExpect(cookie().secure(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, false))
				.andReturn();
		// @formatter:on
    Cookie cookie = rememberMeCookie(result);
    // @formatter:off
		this.mvc.perform(get("/authenticated").cookie(cookie))
				.andExpect(status().isOk());
		// @formatter:on
    JdbcTemplate template = this.spring.getContext().getBean(JdbcTemplate.class);
    int count = template.queryForObject("select count(*) from persistent_logins", int.class);
    assertThat(count).isEqualTo(1);
  }

  @Test
  public void requestWithRememberMeWhenUsingCustomDataSourceThenAutomaticallyReauthenticates() throws Exception {
    this.spring.configLocations(xml("WithDataSource")).autowire();
    TestDataSource dataSource = this.spring.getContext().getBean(TestDataSource.class);
    JdbcTemplate template = new JdbcTemplate(dataSource);
    template.execute(JdbcTokenRepositoryImpl.CREATE_TABLE_SQL);
    // @formatter:off
		MvcResult result = rememberAuthentication("user", "password")
				.andExpect(cookie().secure(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, false))
				.andReturn();
		// @formatter:on
    Cookie cookie = rememberMeCookie(result);
    // @formatter:off
		this.mvc.perform(get("/authenticated").cookie(cookie))
				.andExpect(status().isOk());
		// @formatter:on
    int count = template.queryForObject("select count(*) from persistent_logins", int.class);
    assertThat(count).isEqualTo(1);
  }

  @Test
  public void requestWithRememberMeWhenUsingAuthenticationSuccessHandlerThenInvokesHandler() throws Exception {
    this.spring.configLocations(xml("WithAuthenticationSuccessHandler")).autowire();
    TestDataSource dataSource = this.spring.getContext().getBean(TestDataSource.class);
    JdbcTemplate template = new JdbcTemplate(dataSource);
    template.execute(JdbcTokenRepositoryImpl.CREATE_TABLE_SQL);
    MvcResult result = rememberAuthentication("user", "password")
            .andExpect(cookie().secure(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, false))
            .andReturn();
    Cookie cookie = rememberMeCookie(result);
    this.mvc.perform(get("/authenticated").cookie(cookie))
            .andExpect(redirectedUrl("/target"));
    int count = template.queryForObject("select count(*) from persistent_logins", int.class);
    assertThat(count).isEqualTo(1);
  }

  @Test
  public void requestWithRememberMeWhenUsingCustomRememberMeServicesThenAuthenticates() throws Exception {
    this.spring.configLocations(xml("WithServicesRef")).autowire();
    MvcResult result = rememberAuthentication("user", "password")
            .andExpect(cookie().secure(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, false))
            .andExpect(cookie().maxAge(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, 5000))
            .andReturn();
    Cookie cookie = rememberMeCookie(result);
    this.mvc.perform(get("/authenticated").cookie(cookie))
            .andExpect(status().isOk());
    this.mvc.perform(post("/logout").cookie(cookie).with(csrf()))
            .andExpect(cookie().maxAge(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, 0))
            .andReturn();
  }

  @Test
  public void logoutWhenUsingRememberMeDefaultsThenCookieIsCancelled() throws Exception {
    this.spring.configLocations(xml("DefaultConfig")).autowire();
    MvcResult result = rememberAuthentication("user", "password").andReturn();
    Cookie cookie = rememberMeCookie(result);
    this.mvc.perform(post("/logout").cookie(cookie).with(csrf()))
            .andExpect(cookie().maxAge(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, 0));
  }

  @Test
  public void requestWithRememberMeWhenTokenValidityIsConfiguredThenCookieReflectsCorrectExpiration()
          throws Exception {
    this.spring.configLocations(xml("TokenValidity")).autowire();
    // @formatter:off
		MvcResult result = rememberAuthentication("user", "password")
				.andExpect(cookie().maxAge(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, 10000))
				.andReturn();
		// @formatter:on
    Cookie cookie = rememberMeCookie(result);
    // @formatter:off
		this.mvc.perform(get("/authenticated").cookie(cookie))
				.andExpect(status().isOk());
		// @formatter:on
  }

  @Test
  public void requestWithRememberMeWhenTokenValidityIsNegativeThenCookieReflectsCorrectExpiration() throws Exception {
    this.spring.configLocations(xml("NegativeTokenValidity")).autowire();
    // @formatter:off
		rememberAuthentication("user", "password")
				.andExpect(cookie().maxAge(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, -1));
		// @formatter:on
  }

  @Test
  public void configureWhenUsingDataSourceAndANegativeTokenValidityThenThrowsWiringException() {
    assertThatExceptionOfType(FatalBeanException.class)
            .isThrownBy(() -> this.spring.configLocations(xml("NegativeTokenValidityWithDataSource")).autowire());
  }

  @Test
  public void requestWithRememberMeWhenTokenValidityIsResolvedByPropertyPlaceholderThenCookieReflectsCorrectExpiration()
          throws Exception {
    this.spring.configLocations(xml("Sec2165")).autowire();
    rememberAuthentication("user", "password")
            .andExpect(cookie().maxAge(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, 30));
  }

  @Test
  public void requestWithRememberMeWhenUseSecureCookieIsTrueThenCookieIsSecure() throws Exception {
    this.spring.configLocations(xml("SecureCookie")).autowire();
    rememberAuthentication("user", "password")
            .andExpect(cookie().secure(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, true));
  }

  /**
   * SEC-1827
   */
  @Test
  public void requestWithRememberMeWhenUseSecureCookieIsFalseThenCookieIsNotSecure() throws Exception {
    this.spring.configLocations(xml("Sec1827")).autowire();
    rememberAuthentication("user", "password")
            .andExpect(cookie().secure(AbstractRememberMeServices.INFRA_SECURITY_REMEMBER_ME_COOKIE_KEY, false));
  }

  @Test
  public void configureWhenUsingPersistentTokenRepositoryAndANegativeTokenValidityThenThrowsWiringException() {
    assertThatExceptionOfType(BeanDefinitionParsingException.class).isThrownBy(
            () -> this.spring.configLocations(xml("NegativeTokenValidityWithPersistentRepository")).autowire());
  }

  @Test
  public void rememberMeWhenCustomSecurityContextHolderStrategyThenUses() throws Exception {
    this.spring.configLocations(xml("WithSecurityContextHolderStrategy")).autowire();
    MvcResult result = rememberAuthentication("user", "password").andReturn();
    Cookie cookie = rememberMeCookie(result);
    // @formatter:off
		this.mvc.perform(get("/authenticated").cookie(cookie))
				.andExpect(status().isOk());
		// @formatter:on
    verify(this.spring.getContext().getBean(SecurityContextHolderStrategy.class), atLeastOnce()).getContext();
  }

  @Test
  public void requestWithRememberMeWhenUsingCustomUserDetailsServiceThenInvokesThisUserDetailsService()
          throws Exception {
    this.spring.configLocations(xml("WithUserDetailsService")).autowire();
    UserDetailsService userDetailsService = this.spring.getContext().getBean(UserDetailsService.class);
    given(userDetailsService.loadUserByUsername("user"))
            .willAnswer((invocation) -> new User("user", "{noop}password", Collections.emptyList()));
    MvcResult result = rememberAuthentication("user", "password").andReturn();
    Cookie cookie = rememberMeCookie(result);
    // @formatter:off
		this.mvc.perform(get("/authenticated").cookie(cookie))
				.andExpect(status().isOk());
		// @formatter:on
    verify(userDetailsService, atLeastOnce()).loadUserByUsername("user");
  }

  /**
   * SEC-742
   */
  @Test
  public void requestWithRememberMeWhenExcludingBasicAuthenticationFilterThenStillReauthenticates() throws Exception {
    this.spring.configLocations(xml("Sec742")).autowire();
    // @formatter:off
		MvcResult result = this.mvc.perform(login("user", "password").param("remember-me", "true").with(csrf()))
				.andExpect(redirectedUrl("/messageList.html"))
				.andReturn();
		// @formatter:on
    Cookie cookie = rememberMeCookie(result);
    // @formatter:off
		this.mvc.perform(get("/authenticated").cookie(cookie))
				.andExpect(status().isOk());
		// @formatter:on
  }

  /**
   * SEC-2119
   */
  @Test
  public void requestWithRememberMeWhenUsingCustomRememberMeParameterThenReauthenticates() throws Exception {
    this.spring.configLocations(xml("WithRememberMeParameter")).autowire();
    // @formatter:off
		MockHttpRequestBuilder request = login("user", "password")
				.param("custom-remember-me-parameter", "true")
				.with(csrf());
		MvcResult result = this.mvc.perform(request)
				.andExpect(redirectedUrl("/"))
				.andReturn();
		// @formatter:on
    Cookie cookie = rememberMeCookie(result);
    // @formatter:off
		this.mvc.perform(get("/authenticated").cookie(cookie))
				.andExpect(status().isOk());
		// @formatter:on
  }

  @Test
  public void configureWhenUsingRememberMeParameterAndServicesRefThenThrowsWiringException() {
    assertThatExceptionOfType(BeanDefinitionParsingException.class)
            .isThrownBy(() -> this.spring.configLocations(xml("WithRememberMeParameterAndServicesRef")).autowire());
  }

  /**
   * SEC-2826
   */
  @Test
  public void authenticateWhenUsingCustomRememberMeCookieNameThenIssuesCookieWithThatName() throws Exception {
    this.spring.configLocations(xml("WithRememberMeCookie")).autowire();
    // @formatter:off
		rememberAuthentication("user", "password")
				.andExpect(cookie().exists("custom-remember-me-cookie"));
		// @formatter:on
  }

  /**
   * SEC-2826
   */
  @Test
  public void configureWhenUsingRememberMeCookieAndServicesRefThenThrowsWiringException() {
    assertThatExceptionOfType(BeanDefinitionParsingException.class)
            .isThrownBy(() -> this.spring.configLocations(xml("WithRememberMeCookieAndServicesRef")).autowire())
            .withMessageContaining("Configuration problem: services-ref can't be used in combination with attributes "
                    + "token-repository-ref,data-source-ref, user-service-ref, token-validity-seconds, "
                    + "use-secure-cookie, remember-me-parameter or remember-me-cookie");
  }

  private ResultActions rememberAuthentication(String username, String password) throws Exception {
    // @formatter:off
		MockHttpRequestBuilder request = login(username, password)
				.param(AbstractRememberMeServices.DEFAULT_PARAMETER, "true")
				.with(csrf());
		return this.mvc.perform(request)
				.andExpect(redirectedUrl("/"));
		// @formatter:on
  }

  private static MockHttpRequestBuilder login(String username, String password) {
    // @formatter:off
		return post("/login")
				.param("username", username)
				.param("password", password);
		// @formatter:on
  }

  private static Cookie rememberMeCookie(MvcResult result) {
    return result.getResponse().getCookie("remember-me");
  }

  private String xml(String configName) {
    return CONFIG_LOCATION_PREFIX + "-" + configName + ".xml";
  }

  @RestController
  static class BasicController {

    @GetMapping("/authenticated")
    String ok() {
      return "ok";
    }

  }

}
