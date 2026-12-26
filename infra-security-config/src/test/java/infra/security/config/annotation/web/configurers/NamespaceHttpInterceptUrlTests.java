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

import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.http.HttpMethod;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.userdetails.PasswordEncodedUser;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.security.web.SecurityFilterChain;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockHttpRequestBuilder;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.authentication;
import static infra.security.test.web.servlet.request.SecurityMockMvcRequestCustomizers.csrf;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.request.MockMvcRequestBuilders.post;
import static infra.test.web.mock.result.MockMvcResultMatchers.redirectedUrl;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

/**
 * Tests to verify that all the functionality of &lt;intercept-url&gt; attributes is
 * present
 *
 * @author Rob Winch
 * @author Josh Cummings
 *
 */
@ExtendWith(InfraTestContextExtension.class)
public class NamespaceHttpInterceptUrlTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void unauthenticatedRequestWhenUrlRequiresAuthenticationThenBehaviorMatchesNamespace() throws Exception {
    this.spring.register(HttpInterceptUrlConfig.class).autowire();
    this.mvc.perform(get("/users")).andExpect(status().isForbidden());
  }

  @Test
  public void authenticatedRequestWhenUrlRequiresElevatedPrivilegesThenBehaviorMatchesNamespace() throws Exception {
    this.spring.register(HttpInterceptUrlConfig.class).autowire();
    MockHttpRequestBuilder requestWithUser = get("/users").with(authentication(user("ROLE_USER")));
    this.mvc.perform(requestWithUser).andExpect(status().isForbidden());
  }

  @Test
  public void authenticatedRequestWhenAuthorizedThenBehaviorMatchesNamespace() throws Exception {
    this.spring.register(HttpInterceptUrlConfig.class, BaseController.class).autowire();
    MockHttpRequestBuilder requestWithAdmin = get("/users").with(authentication(user("ROLE_ADMIN")));
    this.mvc.perform(requestWithAdmin).andExpect(status().isOk()).andReturn();
  }

  @Test
  @Disabled
  public void requestWhenMappedByPostInterceptUrlThenBehaviorMatchesNamespace() throws Exception {
    this.spring.register(HttpInterceptUrlConfig.class, BaseController.class).autowire();
    MockHttpRequestBuilder getWithUser = get("/admin/post").with(authentication(user("ROLE_USER")));
    this.mvc.perform(getWithUser).andExpect(status().isOk());
    MockHttpRequestBuilder postWithUser = post("/admin/post").with(authentication(user("ROLE_USER")));
    this.mvc.perform(postWithUser).andExpect(status().isForbidden());
    MockHttpRequestBuilder requestWithAdmin = post("/admin/post").with(csrf())
            .with(authentication(user("ROLE_ADMIN")));
    this.mvc.perform(requestWithAdmin).andExpect(status().isOk());
  }

  @Test
  public void requestWhenRequiresChannelThenBehaviorMatchesNamespace() throws Exception {
    this.spring.register(HttpInterceptUrlConfig.class).autowire();
    this.mvc.perform(get("/login")).andExpect(redirectedUrl("https://localhost/login"));
    this.mvc.perform(get("/secured/a")).andExpect(redirectedUrl("https://localhost/secured/a"));
    this.mvc.perform(get("https://localhost/user")).andExpect(redirectedUrl("http://localhost/user"));
  }

  private static Authentication user(String role) {
    return UsernamePasswordAuthenticationToken.authenticated("user", null,
            AuthorityUtils.createAuthorityList(role));
  }

  @Configuration
  @EnableWebSecurity
  @EnableWebMvc
  static class HttpInterceptUrlConfig {

    @Bean
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
      http.authorizeHttpRequests((requests) -> requests.requestMatchers(
                              // the line below is similar to intercept-url@pattern:
                              //    <intercept-url pattern="/users**" access="hasRole('ROLE_ADMIN')"/>
                              //" access="hasRole('ROLE_ADMIN')"/>
                              "/users**", "/sessions/**").hasRole("ADMIN").requestMatchers(
                              // the line below is similar to intercept-url@method:
                              //    <intercept-url pattern="/admin/post" access="hasRole('ROLE_ADMIN')" method="POST"/>
                              //" access="hasRole('ROLE_ADMIN')" method="POST"/>
                              HttpMethod.POST, "/admin/post", "/admin/another-post/**").hasRole("ADMIN")
                      .requestMatchers("/signup").permitAll()
                      .anyRequest().hasRole("USER"))
//              .redirectToHttps()
//              .requiresChannel((channel) -> channel.requestMatchers("/login", "/secured/**")
//                      // NOTE: channel security is configured separately of authorization (i.e. intercept-url@access
//                      // the line below is similar to intercept-url@requires-channel="https":
//                      //    <intercept-url pattern="/login" requires-channel="https"/>
//                      //" requires-channel="https"/>
//                      .requiresSecure().anyRequest().requiresInsecure());

      ;
      return http.build();
    }

    @Bean
    UserDetailsService userDetailsService() {
      return new InMemoryUserDetailsManager(PasswordEncodedUser.user(), PasswordEncodedUser.admin());
    }

  }

  @RestController
  static class BaseController {

    @GetMapping("/users")
    String users() {
      return "ok";
    }

    @GetMapping("/sessions")
    String sessions() {
      return "sessions";
    }

    @RequestMapping("/admin/post")
    String adminPost() {
      return "adminPost";
    }

    @GetMapping("/admin/another-post")
    String adminAnotherPost() {
      return "adminAnotherPost";
    }

    @GetMapping("/signup")
    String signup() {
      return "signup";
    }

  }

}
