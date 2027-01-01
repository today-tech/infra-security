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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.docs.web.configuration.httpsecuritycustomizerbean;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.test.web.mock.MockMvc;
import infra.web.annotation.GetMapping;
import infra.web.annotation.RestController;
import infra.web.config.annotation.EnableWebMvc;

import static infra.security.test.web.mock.request.SecurityMockMvcRequestCustomizers.user;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.header;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;

@ExtendWith(InfraTestContextExtension.class)
public class HttpSecurityCustomizerBeanTests {

  public final InfraTestContext infra = new InfraTestContext(this).mockMvcWithDispatcherFilters();

  @Autowired
  private MockMvc mockMvc;

  @Test
  void httpSecurityCustomizer() throws Exception {
    this.infra.register(HttpSecurityCustomizerBeanConfiguration.class, HomeController.class).autowire();
    this.mockMvc.perform(get("/"))
            .andExpect(status().is3xxRedirection())
            .andExpect(header().string("Location", "https://localhost/"));
    this.mockMvc.perform(get("https://localhost/").with(user("user")))
            .andExpect(status().isOk())
            .andExpect(header().string("Content-Security-Policy", "object-src 'none'"));
  }

  @EnableWebMvc
  @RestController
  static class HomeController {

    @GetMapping("/")
    String home() {
      return "home";
    }

  }

}
