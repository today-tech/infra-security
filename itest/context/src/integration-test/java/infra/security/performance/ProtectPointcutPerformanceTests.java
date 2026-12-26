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

package infra.security.performance;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import infra.beans.BeansException;
import infra.context.ApplicationContext;
import infra.context.ApplicationContextAware;
import infra.test.context.ContextConfiguration;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.util.StopWatch;

import infra.security.authentication.AuthenticationCredentialsNotFoundException;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.session.SessionRegistry;

import static org.assertj.core.api.Assertions.fail;

/**
 * @author Luke Taylor
 */
@ContextConfiguration(locations = { "/protect-pointcut-performance-app-context.xml" })
@ExtendWith(InfraExtension.class)
public class ProtectPointcutPerformanceTests implements ApplicationContextAware {

  ApplicationContext ctx;

  @BeforeEach
  public void clearContext() {
    SecurityContextHolder.clearContext();
  }

  // Method for use with profiler
  @Test
  public void usingPrototypeDoesNotParsePointcutOnEachCall() {
    StopWatch sw = new StopWatch();
    sw.start();
    for (int i = 0; i < 1000; i++) {
      try {
        SessionRegistry reg = (SessionRegistry) this.ctx.getBean("sessionRegistryPrototype");
        reg.getAllPrincipals();
        fail("Expected AuthenticationCredentialsNotFoundException");
      }
      catch (AuthenticationCredentialsNotFoundException expected) {
      }
    }
    sw.stop();
    // assertThat(sw.getTotalTimeMillis() < 1000).isTrue();

  }

  @Override
  public void setApplicationContext(ApplicationContext applicationContext) throws BeansException {
    this.ctx = applicationContext;
  }

}
