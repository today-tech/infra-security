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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.security.authentication.TestAuthentication;
import infra.security.config.test.InfraTestContext;
import infra.security.test.context.annotation.SecurityTestExecutionListeners;
import infra.security.web.access.AuthorizationManagerWebInvocationPrivilegeEvaluator.HttpContextTransformer;
import infra.security.web.access.WebInvocationPrivilegeEvaluator;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.context.web.WebAppConfiguration;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 */
@ContextConfiguration
@WebAppConfiguration
@ExtendWith({ InfraExtension.class })
@SecurityTestExecutionListeners
public class AuthorizationManagerWebInvocationPrivilegeEvaluatorConfigTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired(required = false)
  HttpContextTransformer requestTransformer;

  @Autowired
  WebInvocationPrivilegeEvaluator wipe;

  @Test
  void webAndTransformerThenWIPEDelegatesToTransformer() {
    this.spring.register(WebConfig.class, TransformerConfig.class).autowire();

    this.wipe.isAllowed("/uri", TestAuthentication.authenticatedUser());

    verify(this.requestTransformer).transform(any());
  }

  @Configuration
  static class TransformerConfig {

    @Bean
    HttpContextTransformer httpServletRequestTransformer() {
      return mock(HttpContextTransformer.class);
    }

  }

  @Configuration
  @EnableWebSecurity
  static class WebConfig {

  }

}
