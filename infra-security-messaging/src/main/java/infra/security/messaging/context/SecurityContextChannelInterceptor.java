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

package infra.security.messaging.context;

import org.jspecify.annotations.Nullable;
import infra.messaging.Message;
import infra.messaging.MessageChannel;
import infra.messaging.MessageHandler;
import infra.messaging.simp.SimpMessageHeaderAccessor;
import infra.messaging.support.ChannelInterceptor;
import infra.messaging.support.ExecutorChannelInterceptor;
import infra.util.Assert;

import java.util.Stack;

import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;

/**
 * <p>
 * Creates a {@link ExecutorChannelInterceptor} that will obtain the
 * {@link Authentication} from the specified {@link Message#getHeaders()}.
 * </p>
 *
 * @author Rob Winch
 */
public final class SecurityContextChannelInterceptor implements ExecutorChannelInterceptor, ChannelInterceptor {

  private static final ThreadLocal<Stack<SecurityContext>> originalContext = new ThreadLocal<>();

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  private SecurityContext empty = this.securityContextHolderStrategy.createEmptyContext();

  private final String authenticationHeaderName;

  private Authentication anonymous = new AnonymousAuthenticationToken("key", "anonymous",
          AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

  /**
   * Creates a new instance using the header of the name
   * {@link SimpMessageHeaderAccessor#USER_HEADER}.
   */
  public SecurityContextChannelInterceptor() {
    this(SimpMessageHeaderAccessor.USER_HEADER);
  }

  /**
   * Creates a new instance that uses the specified header to obtain the
   * {@link Authentication}.
   *
   * @param authenticationHeaderName the header name to obtain the
   * {@link Authentication}. Cannot be null.
   */
  public SecurityContextChannelInterceptor(String authenticationHeaderName) {
    Assert.notNull(authenticationHeaderName, "authenticationHeaderName is required");
    this.authenticationHeaderName = authenticationHeaderName;
  }

  /**
   * Allows setting the Authentication used for anonymous authentication. Default is:
   *
   * <pre>
   * new AnonymousAuthenticationToken(&quot;key&quot;, &quot;anonymous&quot;,
   * 		AuthorityUtils.createAuthorityList(&quot;ROLE_ANONYMOUS&quot;));
   * </pre>
   *
   * @param authentication the Authentication used for anonymous authentication. Cannot
   * be null.
   */
  public void setAnonymousAuthentication(Authentication authentication) {
    Assert.notNull(authentication, "authentication is required");
    this.anonymous = authentication;
  }

  @Override
  public Message<?> preSend(Message<?> message, MessageChannel channel) {
    setup(message);
    return message;
  }

  @Override
  public void afterSendCompletion(Message<?> message, MessageChannel channel, boolean sent, @Nullable Exception ex) {
    cleanup();
  }

  @Override
  public Message<?> beforeHandle(Message<?> message, MessageChannel channel, MessageHandler handler) {
    setup(message);
    return message;
  }

  @Override
  public void afterMessageHandled(Message<?> message, MessageChannel channel, MessageHandler handler,
          @Nullable Exception ex) {
    cleanup();
  }

  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy strategy) {
    this.securityContextHolderStrategy = strategy;
    this.empty = this.securityContextHolderStrategy.createEmptyContext();
  }

  private void setup(Message<?> message) {
    SecurityContext currentContext = this.securityContextHolderStrategy.getContext();
    Stack<SecurityContext> contextStack = originalContext.get();
    if (contextStack == null) {
      contextStack = new Stack<>();
      originalContext.set(contextStack);
    }
    contextStack.push(currentContext);
    Object user = message.getHeaders().get(this.authenticationHeaderName);
    Authentication authentication = getAuthentication(user);
    SecurityContext context = this.securityContextHolderStrategy.createEmptyContext();
    context.setAuthentication(authentication);
    this.securityContextHolderStrategy.setContext(context);
  }

  private Authentication getAuthentication(@Nullable Object user) {
    if ((user instanceof Authentication)) {
      return (Authentication) user;
    }
    return this.anonymous;
  }

  private void cleanup() {
    Stack<SecurityContext> contextStack = originalContext.get();
    if (contextStack == null || contextStack.isEmpty()) {
      this.securityContextHolderStrategy.clearContext();
      originalContext.remove();
      return;
    }
    SecurityContext context = contextStack.pop();
    try {
      if (SecurityContextChannelInterceptor.this.empty.equals(context)) {
        this.securityContextHolderStrategy.clearContext();
        originalContext.remove();
      }
      else {
        this.securityContextHolderStrategy.setContext(context);
      }
    }
    catch (Throwable ex) {
      this.securityContextHolderStrategy.clearContext();
    }
  }

}
