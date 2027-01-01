/*
 * Copyright 2002-2024 the original author or authors.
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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package example;

import infra.app.Application;
import infra.app.InfraApplication;
import infra.context.annotation.Bean;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.core.userdetails.User;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.crypto.factory.PasswordEncoderFactories;
import infra.security.provisioning.InMemoryUserDetailsManager;
import infra.session.config.EnableSession;
import infra.web.annotation.GET;
import infra.web.annotation.RestController;

/**
 * Hello Security application.
 *
 * @author Joe Grandja
 */
@InfraApplication
@RestController
@EnableSession
@EnableWebSecurity
public class HelloSecurityApplication {

  /**
   * Start the form login and HTTP Basic example.
   * @param args application arguments
   */
  public static void main(String[] args) {
    Application.run(HelloSecurityApplication.class, args);
  }

  @Bean
  UserDetailsService users() {
    var encoder = PasswordEncoderFactories.createDelegatingPasswordEncoder();
    var user = User.withUsername("user").password(encoder.encode("password")).roles("USER").build();
    return new InMemoryUserDetailsManager(user);
  }

  /**
   * @return the greeting shown after successful authentication
   */
  @GET("/")
  public String hello() {
    return "Hello, INFRA Security!";
  }

}
