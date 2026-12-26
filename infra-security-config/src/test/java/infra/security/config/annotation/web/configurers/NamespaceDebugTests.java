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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.slf4j.LoggerFactory;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.Appender;
import infra.beans.factory.annotation.Autowired;
import infra.context.annotation.Configuration;
import infra.security.config.annotation.web.configuration.EnableWebSecurity;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.web.debug.DebugFilter;
import infra.test.web.mock.MockMvc;

import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/**
 * Tests to verify {@code EnableWebSecurity(debug)} functionality
 *
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith(InfraTestContextExtension.class)
public class NamespaceDebugTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired
  MockMvc mvc;

  @Test
  public void requestWhenDebugSetToTrueThenLogsDebugInformation() throws Exception {
    Appender<ILoggingEvent> appender = mockAppenderFor("Security Debugger");
    this.spring.register(DebugWebSecurity.class).autowire();
    this.mvc.perform(get("/"));
    verify(appender, atLeastOnce()).doAppend(any(ILoggingEvent.class));
  }

  @Test
  public void requestWhenDebugSetToFalseThenDoesNotLogDebugInformation() throws Exception {
    Appender<ILoggingEvent> appender = mockAppenderFor("Security Debugger");
    this.spring.register(NoDebugWebSecurity.class).autowire();
    this.mvc.perform(get("/"));
    assertThat(filterChainClass()).isNotEqualTo(DebugFilter.class);
    verify(appender, never()).doAppend(any(ILoggingEvent.class));
  }

  private Appender<ILoggingEvent> mockAppenderFor(String name) {
    Appender<ILoggingEvent> appender = mock(Appender.class);
    Logger logger = (Logger) LoggerFactory.getLogger(name);
    logger.setLevel(Level.DEBUG);
    logger.addAppender(appender);
    return appender;
  }

  private Class<?> filterChainClass() {
    return this.spring.getContext().getBean("infraSecurityFilterChain").getClass();
  }

  @Configuration
  @EnableWebSecurity(debug = true)
  static class DebugWebSecurity {

  }

  @Configuration
  @EnableWebSecurity
  static class NoDebugWebSecurity {

  }

}
