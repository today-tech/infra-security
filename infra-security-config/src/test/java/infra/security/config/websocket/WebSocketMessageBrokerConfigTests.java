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

package infra.security.config.websocket;

import org.assertj.core.api.ThrowableAssert;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;

import infra.beans.BeansException;
import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.config.BeanDefinition;
import infra.beans.factory.config.ConfigurableBeanFactory;
import infra.beans.factory.parsing.BeanDefinitionParsingException;
import infra.beans.factory.support.BeanDefinitionRegistry;
import infra.beans.factory.support.BeanDefinitionRegistryPostProcessor;
import infra.beans.factory.support.RootBeanDefinition;
import infra.context.ApplicationContext;
import infra.core.task.SyncTaskExecutor;
import infra.expression.EvaluationContext;
import infra.expression.spel.support.StandardEvaluationContext;
import infra.messaging.Message;
import infra.messaging.MessageChannel;
import infra.messaging.handler.annotation.MessageMapping;
import infra.messaging.simp.SimpMessageHeaderAccessor;
import infra.messaging.simp.SimpMessageType;
import infra.messaging.support.ChannelInterceptor;
import infra.messaging.support.ExecutorSubscribableChannel;
import infra.messaging.support.GenericMessage;
import infra.security.access.AccessDeniedException;
import infra.security.access.expression.SecurityExpressionOperations;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationManager;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.core.Authentication;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.core.context.SecurityContextImpl;
import infra.security.messaging.access.expression.DefaultMessageSecurityExpressionHandler;
import infra.security.messaging.access.expression.MessageSecurityExpressionRoot;
import infra.security.test.context.annotation.SecurityTestExecutionListeners;
import infra.security.test.context.support.WithMockUser;
import infra.security.web.csrf.CsrfToken;
import infra.security.web.csrf.DefaultCsrfToken;
import infra.security.web.csrf.DeferredCsrfToken;
import infra.security.web.csrf.InvalidCsrfTokenException;
import infra.stereotype.Controller;
import infra.test.context.junit.jupiter.InfraExtension;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.MvcResult;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.web.ServerHttpExchange;
import infra.web.handler.method.HandlerParameter;
import infra.web.handler.method.ParameterResolvingStrategy;
import infra.web.socket.WebSocketHandler;
import infra.web.socket.WebSocketSession;
import infra.web.socket.server.HandshakeFailureException;
import infra.web.socket.server.HandshakeHandler;

import static infra.security.web.csrf.CsrfTokenAssert.assertThatCsrfToken;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith({ InfraExtension.class, InfraTestContextExtension.class })
@SecurityTestExecutionListeners
public class WebSocketMessageBrokerConfigTests {

  private static final String CONFIG_LOCATION_PREFIX = "classpath:infra/security/config/websocket/WebSocketMessageBrokerConfigTests";

  /*
   * Token format: "token" length random pad bytes + "token" (each byte UTF8 ^= 1).
   */
  private static final byte[] XOR_CSRF_TOKEN_BYTES = new byte[] { 1, 1, 1, 1, 1, 117, 110, 106, 100, 111 };

  private static final String XOR_CSRF_TOKEN_VALUE = Base64.getEncoder().encodeToString(XOR_CSRF_TOKEN_BYTES);

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired(required = false)
  private MessageChannel clientInboundChannel;

  @Autowired(required = false)
  private MessageController messageController;

  @Autowired(required = false)
  private MessageWithArgumentController messageWithArgumentController;

  @Autowired(required = false)
  private TestHandshakeHandler testHandshakeHandler;

  private CsrfToken token = new DefaultCsrfToken("header", "param", "token");

  @Test
  public void sendWhenNoIdSpecifiedThenIntegratesWithClientInboundChannel() {
    this.infra.configLocations(xml("NoIdConfig")).autowire();
    this.clientInboundChannel.send(message("/permitAll"));
    assertThatExceptionOfType(Exception.class).isThrownBy(() -> this.clientInboundChannel.send(message("/denyAll")))
            .withCauseInstanceOf(AccessDeniedException.class);
  }

  @Test
  public void sendWhenAnonymousMessageWithConnectMessageTypeThenPermitted() {
    this.infra.configLocations(xml("NoIdConfig")).autowire();
    SimpMessageHeaderAccessor headers = SimpMessageHeaderAccessor.create(SimpMessageType.CONNECT);
    headers.setNativeHeader(this.token.getHeaderName(), XOR_CSRF_TOKEN_VALUE);
    this.clientInboundChannel.send(message("/permitAll", headers));
  }

  @Test
  public void sendWhenAnonymousMessageWithConnectAckMessageTypeThenPermitted() {
    this.infra.configLocations(xml("NoIdConfig")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.CONNECT_ACK);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithDisconnectMessageTypeThenPermitted() {
    this.infra.configLocations(xml("NoIdConfig")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.DISCONNECT);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithDisconnectAckMessageTypeThenPermitted() {
    this.infra.configLocations(xml("NoIdConfig")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.DISCONNECT_ACK);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithHeartbeatMessageTypeThenPermitted() {
    this.infra.configLocations(xml("NoIdConfig")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.HEARTBEAT);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithMessageMessageTypeThenPermitted() {
    this.infra.configLocations(xml("NoIdConfig")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.MESSAGE);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithOtherMessageTypeThenPermitted() {
    this.infra.configLocations(xml("NoIdConfig")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.OTHER);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithSubscribeMessageTypeThenPermitted() {
    this.infra.configLocations(xml("NoIdConfig")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.SUBSCRIBE);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithUnsubscribeMessageTypeThenPermitted() {
    this.infra.configLocations(xml("NoIdConfig")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.UNSUBSCRIBE);
    send(message);
  }

  @Test
  public void sendWhenNoIdSpecifiedThenIntegratesWithAuthorizationManager() {
    this.infra.configLocations(xml("NoIdAuthorizationManager")).autowire();
    this.clientInboundChannel.send(message("/permitAll"));
    assertThatExceptionOfType(Exception.class).isThrownBy(() -> this.clientInboundChannel.send(message("/denyAll")))
            .withCauseInstanceOf(AccessDeniedException.class);
  }

  @Test
  public void sendWhenAnonymousMessageWithConnectMessageTypeThenAuthorizationManagerPermits() {
    this.infra.configLocations(xml("NoIdAuthorizationManager")).autowire();
    SimpMessageHeaderAccessor headers = SimpMessageHeaderAccessor.create(SimpMessageType.CONNECT);
    headers.setNativeHeader(this.token.getHeaderName(), XOR_CSRF_TOKEN_VALUE);
    this.clientInboundChannel.send(message("/permitAll", headers));
  }

  @Test
  public void sendWhenAnonymousMessageWithConnectAckMessageTypeThenAuthorizationManagerPermits() {
    this.infra.configLocations(xml("NoIdAuthorizationManager")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.CONNECT_ACK);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithDisconnectMessageTypeThenAuthorizationManagerPermits() {
    this.infra.configLocations(xml("NoIdAuthorizationManager")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.DISCONNECT);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithDisconnectAckMessageTypeThenAuthorizationManagerPermits() {
    this.infra.configLocations(xml("NoIdAuthorizationManager")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.DISCONNECT_ACK);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithHeartbeatMessageTypeThenAuthorizationManagerPermits() {
    this.infra.configLocations(xml("NoIdAuthorizationManager")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.HEARTBEAT);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithMessageMessageTypeThenAuthorizationManagerPermits() {
    this.infra.configLocations(xml("NoIdAuthorizationManager")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.MESSAGE);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithOtherMessageTypeThenAuthorizationManagerPermits() {
    this.infra.configLocations(xml("NoIdAuthorizationManager")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.OTHER);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithSubscribeMessageTypeThenAuthorizationManagerPermits() {
    this.infra.configLocations(xml("NoIdAuthorizationManager")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.SUBSCRIBE);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithUnsubscribeMessageTypeThenAuthorizationManagerPermits() {
    this.infra.configLocations(xml("NoIdAuthorizationManager")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.UNSUBSCRIBE);
    send(message);
  }

  @Test
  public void sendWhenAnonymousMessageWithCustomSecurityContextHolderStrategyAndAuthorizationManagerThenUses() {
    this.infra.configLocations(xml("WithSecurityContextHolderStrategy")).autowire();
    SecurityContextHolderStrategy strategy = this.infra.getContext().getBean(SecurityContextHolderStrategy.class);
    Message<?> message = message("/authenticated", SimpMessageType.CONNECT);
    send(message);
    verify(strategy).getContext();
  }

  @Test
  public void sendWhenConnectWithoutCsrfTokenThenDenied() {
    this.infra.configLocations(xml("SyncConfig")).autowire();
    Message<?> message = message("/message", SimpMessageType.CONNECT);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(InvalidCsrfTokenException.class);
  }

  @Test
  public void sendWhenConnectWithSameOriginDisabledThenCsrfTokenNotRequired() {
    this.infra.configLocations(xml("SyncSameOriginDisabledConfig")).autowire();
    Message<?> message = message("/message", SimpMessageType.CONNECT);
    send(message);
  }

  @Test
  public void sendWhenInterceptWiredForMessageTypeThenDeniesOnTypeMismatch() {
    this.infra.configLocations(xml("MessageInterceptTypeConfig")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.MESSAGE);
    send(message);
    message = message("/permitAll", SimpMessageType.UNSUBSCRIBE);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
    message = message("/anyOther", SimpMessageType.MESSAGE);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
  }

  @Test
  public void sendWhenInterceptWiredForMessageTypeThenAuthorizationManagerDeniesOnTypeMismatch() {
    this.infra.configLocations(xml("MessageInterceptTypeAuthorizationManager")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.MESSAGE);
    send(message);
    message = message("/permitAll", SimpMessageType.UNSUBSCRIBE);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
    message = message("/anyOther", SimpMessageType.MESSAGE);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
  }

  @Test
  public void sendWhenInterceptWiredForSubscribeTypeThenDeniesOnTypeMismatch() {
    this.infra.configLocations(xml("SubscribeInterceptTypeConfig")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.SUBSCRIBE);
    send(message);
    message = message("/permitAll", SimpMessageType.UNSUBSCRIBE);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
    message = message("/anyOther", SimpMessageType.SUBSCRIBE);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
  }

  @Test
  public void sendWhenInterceptWiredForSubscribeTypeThenAuthorizationManagerDeniesOnTypeMismatch() {
    this.infra.configLocations(xml("SubscribeInterceptTypeAuthorizationManager")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.SUBSCRIBE);
    send(message);
    message = message("/permitAll", SimpMessageType.UNSUBSCRIBE);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
    message = message("/anyOther", SimpMessageType.SUBSCRIBE);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
  }

  @Test
  public void sendWhenPathPatternFactoryBeanThenConstructsPatternsWithPathPattern() {
    this.infra.configLocations(xml("SubscribeInterceptTypePathPattern")).autowire();
    Message<?> message = message("/permitAll", SimpMessageType.SUBSCRIBE);
    send(message);
    message = message("/permitAll", SimpMessageType.UNSUBSCRIBE);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
    message = message("/anyOther", SimpMessageType.SUBSCRIBE);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
  }

  @Test
  public void sendWhenCaseInsensitivePathPatternParserThenMatchesMixedCase() {
    this.infra.configLocations(xml("SubscribeInterceptTypePathPatternParser")).autowire();
    Message<?> message = message("/peRmItAll", SimpMessageType.SUBSCRIBE);
    send(message);
    message = message("/peRmKtAll", SimpMessageType.UNSUBSCRIBE);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
    message = message("/aNyOtHer", SimpMessageType.SUBSCRIBE);
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
  }

  @Test
  public void configureWhenUsingConnectMessageTypeThenAutowireFails() {
    assertThatExceptionOfType(BeanDefinitionParsingException.class)
            .isThrownBy(() -> this.infra.configLocations(xml("ConnectInterceptTypeConfig")).autowire());
  }

  @Test
  public void configureWhenUsingConnectAckMessageTypeThenAutowireFails() {
    assertThatExceptionOfType(BeanDefinitionParsingException.class)
            .isThrownBy(() -> this.infra.configLocations(xml("ConnectAckInterceptTypeConfig")).autowire());
  }

  @Test
  public void configureWhenUsingDisconnectMessageTypeThenAutowireFails() {
    assertThatExceptionOfType(BeanDefinitionParsingException.class)
            .isThrownBy(() -> this.infra.configLocations(xml("DisconnectInterceptTypeConfig")).autowire());
  }

  @Test
  public void configureWhenUsingDisconnectAckMessageTypeThenAutowireFails() {
    assertThatExceptionOfType(BeanDefinitionParsingException.class)
            .isThrownBy(() -> this.infra.configLocations(xml("DisconnectAckInterceptTypeConfig")).autowire());
  }

  @Test
  public void configureWhenUsingHeartbeatMessageTypeThenAutowireFails() {
    assertThatExceptionOfType(BeanDefinitionParsingException.class)
            .isThrownBy(() -> this.infra.configLocations(xml("HeartbeatInterceptTypeConfig")).autowire());
  }

  @Test
  public void configureWhenUsingOtherMessageTypeThenAutowireFails() {
    assertThatExceptionOfType(BeanDefinitionParsingException.class)
            .isThrownBy(() -> this.infra.configLocations(xml("OtherInterceptTypeConfig")).autowire());
  }

  @Test
  public void configureWhenUsingUnsubscribeMessageTypeThenAutowireFails() {
    assertThatExceptionOfType(BeanDefinitionParsingException.class)
            .isThrownBy(() -> this.infra.configLocations(xml("UnsubscribeInterceptTypeConfig")).autowire());
  }

  @Test
  public void sendWhenNoIdMessageThenAuthenticationPrincipalResolved() {
    this.infra.configLocations(xml("SyncConfig")).autowire();
    this.clientInboundChannel.send(message("/message"));
    assertThat(this.messageController.username).isEqualTo("anonymous");
  }

  @Test
  public void sendMessageWhenMetaAnnotationThenAuthenticationPrincipalResolved() {
    this.infra.configLocations(xml("SyncConfig")).autowire();
    Authentication harold = new TestingAuthenticationToken("harold", "password", "ROLE_USER");
    try {
      getSecurityContextHolderStrategy().setContext(new SecurityContextImpl(harold));
      this.clientInboundChannel.send(message("/hi"));
      assertThat(this.infra.getContext().getBean(MessageController.class).message).isEqualTo("Hi, Harold!");
      Authentication user = new TestingAuthenticationToken("user", "password", "ROLE_USER");
      getSecurityContextHolderStrategy().setContext(new SecurityContextImpl(user));
      this.clientInboundChannel.send(message("/hi"));
      assertThat(this.infra.getContext().getBean(MessageController.class).message).isEqualTo("Hi, Stranger!");
    }
    finally {
      getSecurityContextHolderStrategy().clearContext();
    }
  }

  @Test
  public void requestWhenConnectMessageThenUsesCsrfTokenHandshakeInterceptor() throws Exception {
    this.infra.configLocations(xml("SyncConfig")).autowire();
    ApplicationContext context = this.infra.getContext();
    MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();
    String csrfAttributeName = CsrfToken.class.getName();
    String customAttributeName = this.getClass().getName();
    MvcResult result = mvc
            .perform(get("/app").requestAttr(DeferredCsrfToken.class.getName(), new TestDeferredCsrfToken(this.token))
                    .sessionAttr(customAttributeName, "attributeValue"))
            .andReturn();
    CsrfToken handshakeToken = (CsrfToken) this.testHandshakeHandler.attributes.get(csrfAttributeName);
    String handshakeValue = (String) this.testHandshakeHandler.attributes.get(customAttributeName);
    String sessionValue = (String) result.getRequest().getSession().getAttribute(customAttributeName);
    assertThatCsrfToken(handshakeToken).isEqualTo(this.token).withFailMessage("CsrfToken is populated");
    assertThat(handshakeValue).isEqualTo(sessionValue)
            .withFailMessage("Explicitly listed session variables are not overridden");
  }

  @Test
  public void requestWhenConnectMessageAndUsingSockJsThenUsesCsrfTokenHandshakeInterceptor() throws Exception {
    this.infra.configLocations(xml("SyncSockJsConfig")).autowire();
    ApplicationContext context = this.infra.getContext();
    MockMvc mvc = MockMvcBuilders.webAppContextSetup(context).build();
    String csrfAttributeName = CsrfToken.class.getName();
    String customAttributeName = this.getClass().getName();
    MvcResult result = mvc
            .perform(get("/app/289/tpyx6mde/websocket")
                    .requestAttr(DeferredCsrfToken.class.getName(), new TestDeferredCsrfToken(this.token))
                    .sessionAttr(customAttributeName, "attributeValue"))
            .andReturn();
    CsrfToken handshakeToken = (CsrfToken) this.testHandshakeHandler.attributes.get(csrfAttributeName);
    String handshakeValue = (String) this.testHandshakeHandler.attributes.get(customAttributeName);
    String sessionValue = (String) result.getRequest().getSession().getAttribute(customAttributeName);
    assertThatCsrfToken(handshakeToken).isEqualTo(this.token).withFailMessage("CsrfToken is populated");
    assertThat(handshakeValue).isEqualTo(sessionValue)
            .withFailMessage("Explicitly listed session variables are not overridden");
  }

  @Test
  public void sendWhenNoIdSpecifiedThenCustomArgumentResolversAreNotOverridden() {
    this.infra.configLocations(xml("SyncCustomArgumentResolverConfig")).autowire();
    this.clientInboundChannel.send(message("/message-with-argument"));
    assertThat(this.messageWithArgumentController.messageArgument).isNotNull();
  }

  @Test
  public void sendWhenUsingCustomPathMatcherThenSecurityAppliesIt() {
    this.infra.configLocations(xml("CustomPathMatcherConfig")).autowire();
    Message<?> message = message("/denyAll.a");
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
    message = message("/denyAll.a.b");
    send(message);
  }

  @Test
  public void sendWhenUsingCustomPathMatcherThenAuthorizationManagerAppliesIt() {
    this.infra.configLocations(xml("CustomPathMatcherAuthorizationManager")).autowire();
    Message<?> message = message("/denyAll.a");
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
    message = message("/denyAll.a.b");
    send(message);
  }

  @Test
  public void sendWhenIdSpecifiedThenSecurityDoesNotIntegrateWithClientInboundChannel() {
    this.infra.configLocations(xml("IdConfig")).autowire();
    Message<?> message = message("/denyAll");
    send(message);
  }

  @Test
  @WithMockUser
  public void sendWhenIdSpecifiedAndExplicitlyIntegratedWhenBrokerUsesClientInboundChannel() {
    this.infra.configLocations(xml("IdIntegratedConfig")).autowire();
    Message<?> message = message("/denyAll");
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
  }

  @Test
  public void sendWhenNoIdSpecifiedThenSecurityDoesntOverrideCustomInterceptors() {
    this.infra.configLocations(xml("CustomInterceptorConfig")).autowire();
    Message<?> message = message("/throwAll");
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(UnsupportedOperationException.class);
  }

  @Test
  @WithMockUser(username = "nile")
  public void sendWhenCustomExpressionHandlerThenAuthorizesAccordingly() {
    this.infra.configLocations(xml("CustomExpressionHandlerConfig")).autowire();
    Message<?> message = message("/denyNile");
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
  }

  @Test
  @WithMockUser(username = "nile")
  public void sendWhenCustomExpressionHandlerThenAuthorizationManagerAuthorizesAccordingly() {
    this.infra.configLocations(xml("CustomExpressionHandlerAuthorizationManager")).autowire();
    Message<?> message = message("/denyNile");
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
  }

  @Test
  public void sendWhenCustomAuthorizationManagerThenAuthorizesAccordingly() {
    this.infra.configLocations(xml("CustomAuthorizationManagerConfig")).autowire();
    AuthorizationManager<Message<?>> authorizationManager = this.infra.getContext()
            .getBean(AuthorizationManager.class);
    given(authorizationManager.authorize(any(), any())).willReturn(new AuthorizationDecision(false));
    Message<?> message = message("/any");
    assertThatExceptionOfType(Exception.class).isThrownBy(send(message))
            .withCauseInstanceOf(AccessDeniedException.class);
    verify(authorizationManager).authorize(any(), any());
  }

  @Test
  public void configureWhenCsrfChannelInterceptorBeanThenUses() {
    this.infra.configLocations(xml("CustomCsrfInterceptor")).autowire();
    ExecutorSubscribableChannel channel = this.infra.getContext()
            .getBean("clientInboundChannel", ExecutorSubscribableChannel.class);
    ChannelInterceptor interceptor = this.infra.getContext()
            .getBean("csrfChannelInterceptor", ChannelInterceptor.class);
    assertThat(channel.getInterceptors()).contains(interceptor);
  }

  private String xml(String configName) {
    return CONFIG_LOCATION_PREFIX + "-" + configName + ".xml";
  }

  private ThrowableAssert.ThrowingCallable send(Message<?> message) {
    return () -> this.clientInboundChannel.send(message);
  }

  private Message<?> message(String destination) {
    return message(destination, SimpMessageType.MESSAGE);
  }

  private Message<?> message(String destination, SimpMessageType type) {
    SimpMessageHeaderAccessor headers = SimpMessageHeaderAccessor.create(type);
    return message(destination, headers);
  }

  private Message<?> message(String destination, SimpMessageHeaderAccessor headers) {
    headers.setSessionId("123");
    headers.setSessionAttributes(new HashMap<>());
    headers.setDestination(destination);
    SecurityContextHolderStrategy strategy = getSecurityContextHolderStrategy();
    if (strategy.getContext().getAuthentication() != null) {
      headers.setUser(strategy.getContext().getAuthentication());
    }
    headers.getSessionAttributes().put(CsrfToken.class.getName(), this.token);
    return new GenericMessage<>("hi", headers.getMessageHeaders());
  }

  private SecurityContextHolderStrategy getSecurityContextHolderStrategy() {
    String[] names = this.infra.getContext().getBeanNamesForType(SecurityContextHolderStrategy.class);
    if (names.length == 1) {
      return this.infra.getContext().getBean(names[0], SecurityContextHolderStrategy.class);
    }
    return SecurityContextHolder.getContextHolderStrategy();
  }

  private static final class TestDeferredCsrfToken implements DeferredCsrfToken {

    private final CsrfToken csrfToken;

    TestDeferredCsrfToken(CsrfToken csrfToken) {
      this.csrfToken = csrfToken;
    }

    @Override
    public CsrfToken get() {
      return this.csrfToken;
    }

    @Override
    public boolean isGenerated() {
      return false;
    }

  }

  @Retention(RetentionPolicy.RUNTIME)
  @Target(ElementType.PARAMETER)
  @AuthenticationPrincipal(expression = "#this.equals('{value}')")
  @interface IsUser {

    String value() default "user";

  }

  @Controller
  static class MessageController {

    String username;

    String message;

    @MessageMapping("/message")
    void authentication(@AuthenticationPrincipal String username) {
      this.username = username;
    }

    @MessageMapping("/hi")
    void sayHello(@IsUser("harold") boolean isHarold) {
      this.message = isHarold ? "Hi, Harold!" : "Hi, Stranger!";
    }

  }

  @Controller
  static class MessageWithArgumentController {

    MessageArgument messageArgument;

    @MessageMapping("/message-with-argument")
    void myCustom(MessageArgument messageArgument) {
      this.messageArgument = messageArgument;
    }

  }

  static class MessageArgument {

    MessageArgument(String notDefaultConstructor) {
    }

  }

  static class MessageArgumentResolver implements ParameterResolvingStrategy {

    @Override
    public boolean supportsParameter(HandlerParameter parameter) {
      return parameter.getParameterType().isAssignableFrom(MessageArgument.class);
    }

    @Override
    public @Nullable Object resolveArgument(ServerHttpExchange context, HandlerParameter parameter) throws Exception {
      return new MessageArgument("");
    }

  }

  static class TestHandshakeHandler implements HandshakeHandler {

    Map<String, Object> attributes;

    @Override
    public @Nullable WebSocketSession doHandshake(ServerHttpExchange context, WebSocketHandler wsHandler, Map<String, Object> attributes) throws HandshakeFailureException {
      this.attributes = attributes;
      return null;
    }

  }

  static class InboundExecutorPostProcessor implements BeanDefinitionRegistryPostProcessor {

    @Override
    public void postProcessBeanDefinitionRegistry(BeanDefinitionRegistry registry) throws BeansException {
      BeanDefinition inbound = registry.getBeanDefinition("clientInboundChannel");
      inbound.getConstructorArgumentValues()
              .addIndexedArgumentValue(0, new RootBeanDefinition(SyncTaskExecutor.class));
    }

    @Override
    public void postProcessBeanFactory(ConfigurableBeanFactory beanFactory) throws BeansException {
    }

  }

  static class ExceptingInterceptor implements ChannelInterceptor {

    @Override
    public Message<?> preSend(Message<?> message, MessageChannel channel) {
      throw new UnsupportedOperationException("no");
    }

  }

  static class DenyNileMessageSecurityExpressionHandler extends DefaultMessageSecurityExpressionHandler<Object> {

    @Override
    protected SecurityExpressionOperations createSecurityExpressionRoot(Authentication authentication,
            Message<Object> invocation) {
      return new MessageSecurityExpressionRoot(authentication, invocation) {
        public boolean denyNile() {
          Authentication auth = getAuthentication();
          return auth != null && !"nile".equals(auth.getName());
        }
      };
    }

    @Override
    public EvaluationContext createEvaluationContext(Supplier<? extends @Nullable Authentication> authentication,
            Message<Object> message) {
      return new StandardEvaluationContext(new MessageSecurityExpressionRoot(authentication, message) {
        public boolean denyNile() {
          Authentication auth = getAuthentication();
          return auth != null && !"nile".equals(auth.getName());
        }
      });
    }

  }

}
