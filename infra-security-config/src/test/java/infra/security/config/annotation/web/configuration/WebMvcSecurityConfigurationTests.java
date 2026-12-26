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

package infra.security.config.annotation.web.configuration;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import infra.beans.factory.annotation.Autowired;
import infra.context.ApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.annotation.AnnotationTemplateExpressionDefaults;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.annotation.CurrentSecurityContext;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContextHolder;
import infra.security.web.csrf.CsrfToken;
import infra.security.web.csrf.DefaultCsrfToken;
import infra.stereotype.Controller;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.ResultMatcher;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.ResponseBody;
import infra.web.config.annotation.EnableWebMvc;
import infra.web.view.ModelAndView;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.content;
import static infra.test.web.mock.result.MockMvcResultMatchers.model;
import static infra.test.web.mock.result.MockMvcResultMatchers.view;

/**
 * @author Rob Winch
 */
@ExtendWith(InfraExtension.class)
@ContextConfiguration
@WebAppConfiguration
public class WebMvcSecurityConfigurationTests {

  @Autowired
  ApplicationContext context;

  MockMvc mockMvc;

  Authentication authentication;

  @BeforeEach
  public void setup() {
    this.mockMvc = MockMvcBuilders.webAppContextSetup(this.context).build();
    this.authentication = new TestingAuthenticationToken("user", "password",
            AuthorityUtils.createAuthorityList("ROLE_USER"));
    SecurityContextHolder.getContext().setAuthentication(this.authentication);
  }

  @AfterEach
  public void cleanup() {
    SecurityContextHolder.clearContext();
  }

  @Test
  public void authenticationPrincipalResolved() throws Exception {
    this.mockMvc.perform(get("/authentication-principal"))
            .andExpect(assertResult(this.authentication.getPrincipal()))
            .andExpect(view().name("authentication-principal-view"));
  }

  @Test
  public void deprecatedAuthenticationPrincipalResolved() throws Exception {
    this.mockMvc.perform(get("/deprecated-authentication-principal"))
            .andExpect(assertResult(this.authentication.getPrincipal()))
            .andExpect(view().name("deprecated-authentication-principal-view"));
  }

  @Test
  public void csrfToken() throws Exception {
    CsrfToken csrfToken = new DefaultCsrfToken("headerName", "paramName", "token");
    MockHttpRequestBuilder request = get("/csrf").requestAttr(CsrfToken.class.getName(), csrfToken);
    this.mockMvc.perform(request).andExpect(assertResult(csrfToken));
  }

  @Test
  public void metaAnnotationWhenTemplateDefaultsBeanThenResolvesExpression() throws Exception {
    this.mockMvc.perform(get("/hi")).andExpect(content().string("Hi, Stranger!"));
    Authentication harold = new TestingAuthenticationToken("harold", "password",
            AuthorityUtils.createAuthorityList("ROLE_USER"));
    SecurityContextHolder.getContext().setAuthentication(harold);
    this.mockMvc.perform(get("/hi")).andExpect(content().string("Hi, Harold!"));
  }

  @Test
  public void resolveMetaAnnotationWhenTemplateDefaultsBeanThenResolvesExpression() throws Exception {
    this.mockMvc.perform(get("/hello")).andExpect(content().string("user"));
    Authentication harold = new TestingAuthenticationToken("harold", "password",
            AuthorityUtils.createAuthorityList("ROLE_USER"));
    SecurityContextHolder.getContext().setAuthentication(harold);
    this.mockMvc.perform(get("/hello")).andExpect(content().string("harold"));
  }

  private ResultMatcher assertResult(Object expected) {
    return model().attribute("result", expected);
  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.PARAMETER)
  @AuthenticationPrincipal(expression = "#this.equals('{value}')")
  @interface IsUser {

    String value() default "user";

  }

  @Target({ ElementType.PARAMETER })
  @Retention(RetentionPolicy.RUNTIME)
  @CurrentSecurityContext(expression = "authentication.{property}")
  @interface CurrentAuthenticationProperty {

    String property();

  }

  @Controller
  static class TestController {

    @RequestMapping("/authentication-principal")
    ModelAndView authenticationPrincipal(@AuthenticationPrincipal String principal) {
      return new ModelAndView("authentication-principal-view", "result", principal);
    }

    @RequestMapping("/deprecated-authentication-principal")
    ModelAndView deprecatedAuthenticationPrincipal(
            @infra.security.web.bind.annotation.AuthenticationPrincipal String principal) {
      return new ModelAndView("deprecated-authentication-principal-view", "result", principal);
    }

    @RequestMapping("/csrf")
    ModelAndView csrf(CsrfToken token) {
      return new ModelAndView("view", "result", token);
    }

    @GetMapping("/hi")
    @ResponseBody
    String ifUser(@IsUser("harold") boolean isHarold) {
      if (isHarold) {
        return "Hi, Harold!";
      }
      else {
        return "Hi, Stranger!";
      }
    }

    @GetMapping("/hello")
    @ResponseBody
    String getCurrentAuthenticationProperty(
            @CurrentAuthenticationProperty(property = "principal") String principal) {
      return principal;
    }

  }

  @Configuration
  @EnableWebMvc
  @EnableWebSecurity
  static class Config {

    @Bean
    TestController testController() {
      return new TestController();
    }

    @Bean
    AnnotationTemplateExpressionDefaults templateExpressionDefaults() {
      return new AnnotationTemplateExpressionDefaults();
    }

  }

}
