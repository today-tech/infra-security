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

import infra.beans.factory.BeanCreationException;
import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.parsing.BeanDefinitionParsingException;
import infra.http.HttpStatus;
import infra.security.access.AccessDeniedException;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.test.context.annotation.SecurityTestExecutionListeners;
import infra.security.test.context.support.WithMockUser;
import infra.security.web.access.AccessDeniedHandler;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.web.mock.MockMvc;
import infra.web.ServerHttpExchange;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static infra.test.web.mock.result.MockMvcResultMatchers.status;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Luke Taylor
 * @author Josh Cummings
 */
@ExtendWith({ InfraExtension.class, InfraTestContextExtension.class })
@SecurityTestExecutionListeners
public class AccessDeniedConfigTests {

  private static final String CONFIG_LOCATION_PREFIX = "classpath:infra/security/config/http/AccessDeniedConfigTests";

  @Autowired
  MockMvc mvc;

  public final InfraTestContext spring = new InfraTestContext(this);

  @Test
  public void configureWhenAccessDeniedHandlerIsMissingLeadingSlashThenException() {
    InfraTestContext context = this.spring.configLocations(this.xml("NoLeadingSlash"));
    assertThatExceptionOfType(BeanCreationException.class).isThrownBy(() -> context.autowire())
            .havingRootCause()
            .withMessageContaining("Property 'errorPage' threw exception");
  }

  @Test
  @WithMockUser
  public void configureWhenAccessDeniedHandlerRefThenAutowire() throws Exception {
    this.spring.configLocations(this.xml("AccessDeniedHandler")).autowire();
    this.mvc.perform(get("/")).andExpect(status().is(HttpStatus.GONE.value()));
  }

  @Test
  public void configureWhenAccessDeniedHandlerUsesPathAndRefThenException() {
    InfraTestContext context = this.spring.configLocations(this.xml("UsesPathAndRef"));
    assertThatExceptionOfType(BeanDefinitionParsingException.class).isThrownBy(() -> context.autowire())
            .withMessageContaining("attribute error-page cannot be used together with the 'ref' attribute");
  }

  private String xml(String configName) {
    return CONFIG_LOCATION_PREFIX + "-" + configName + ".xml";
  }

  public static class GoneAccessDeniedHandler implements AccessDeniedHandler {

    @Override
    public void handle(ServerHttpExchange request,
            AccessDeniedException accessDeniedException) {
      request.setStatus(HttpStatus.GONE.value());
    }

  }

}
