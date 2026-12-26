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

package infra.security.config.annotation.web.socket;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.HashMap;

import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.messaging.Message;
import infra.messaging.MessageChannel;
import infra.messaging.MessageDeliveryException;
import infra.messaging.handler.annotation.MessageMapping;
import infra.messaging.simp.SimpMessageHeaderAccessor;
import infra.messaging.simp.SimpMessageType;
import infra.messaging.support.GenericMessage;
import infra.security.access.AccessDeniedException;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authorization.AuthorizationManager;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.messaging.access.intercept.MessageMatcherDelegatingAuthorizationManager;
import infra.security.web.csrf.CsrfToken;
import infra.security.web.csrf.DefaultCsrfToken;
import infra.stereotype.Controller;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

public class WebSocketMessageBrokerSecurityConfigurationDocTests {

  AnnotationConfigApplicationContext context;

  TestingAuthenticationToken messageUser;

  CsrfToken token;

  String sessionAttr;

  @BeforeEach
  public void setup() {
    this.token = new DefaultCsrfToken("header", "param", "token");
    this.sessionAttr = "sessionAttr";
    this.messageUser = new TestingAuthenticationToken("user", "pass", "ROLE_USER");
  }

  @AfterEach
  public void cleanup() {
    if (this.context != null) {
      this.context.close();
    }
  }

  @Test
  public void securityMappings() {
    loadConfig(WebSocketSecurityConfig.class);
    clientInboundChannel().send(message("/user/queue/errors", SimpMessageType.SUBSCRIBE));
    assertThatExceptionOfType(MessageDeliveryException.class)
            .isThrownBy(() -> clientInboundChannel().send(message("/denyAll", SimpMessageType.MESSAGE)))
            .withCauseInstanceOf(AccessDeniedException.class);
  }

  private void loadConfig(Class<?>... configs) {
    this.context = new AnnotationConfigApplicationContext();
    this.context.register(configs);
    this.context.register(WebSocketConfig.class, SyncExecutorConfig.class);
    this.context.refresh();
  }

  private MessageChannel clientInboundChannel() {
    return this.context.getBean("clientInboundChannel", MessageChannel.class);
  }

  private Message<String> message(String destination, SimpMessageType type) {
    SimpMessageHeaderAccessor headers = SimpMessageHeaderAccessor.create(type);
    return message(headers, destination);
  }

  private Message<String> message(SimpMessageHeaderAccessor headers, String destination) {
    headers.setSessionId("123");
    headers.setSessionAttributes(new HashMap<>());
    if (destination != null) {
      headers.setDestination(destination);
    }
    if (this.messageUser != null) {
      headers.setUser(this.messageUser);
    }
    return new GenericMessage<>("hi", headers.getMessageHeaders());
  }

  @Controller
  static class MyController {

    @MessageMapping("/authentication")
    void authentication(@AuthenticationPrincipal String un) {
      // ... do something ...
    }

  }

  @Configuration
  @EnableWebSocketSecurity
  static class WebSocketSecurityConfig {

    @Bean
    AuthorizationManager<Message<?>> authorizationManager(
            MessageMatcherDelegatingAuthorizationManager.Builder messages) {
      messages.nullDestMatcher()
              .authenticated()
              // <1>
              .simpSubscribeDestMatchers("/user/queue/errors")
              .permitAll()
              // <2>
              .simpDestMatchers("/app/**")
              .hasRole("USER")
              // <3>
              .simpSubscribeDestMatchers("/user/**", "/topic/friends/*")
              .hasRole("USER") // <4>
              .simpTypeMatchers(SimpMessageType.MESSAGE, SimpMessageType.SUBSCRIBE)
              .denyAll() // <5>
              .anyMessage()
              .denyAll(); // <6>
      return messages.build();
    }

  }

  @Configuration
  static class WebSocketConfig {

    @Bean
    MyController myController() {
      return new MyController();
    }

  }

  @Configuration
  static class SyncExecutorConfig {

    @Bean
    static SyncExecutorSubscribableChannelPostProcessor postProcessor() {
      return new SyncExecutorSubscribableChannelPostProcessor();
    }

  }

}
