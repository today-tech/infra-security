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

package infra.security.authentication;

import org.jspecify.annotations.Nullable;

import infra.context.MessageSource;
import infra.context.MessageSourceAware;
import infra.context.support.MessageSourceAccessor;
import infra.util.Assert;

import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.InfraSecurityMessageSource;

/**
 * An {@link AuthenticationProvider} implementation that validates
 * {@link AnonymousAuthenticationToken}s.
 * <p>
 * To be successfully validated, the {@link AnonymousAuthenticationToken#getKeyHash()}
 * must match this class' {@link #getKey()}.
 *
 * @author Ben Alex
 */
public class AnonymousAuthenticationProvider implements AuthenticationProvider, MessageSourceAware {

  protected MessageSourceAccessor messages = InfraSecurityMessageSource.getAccessor();

  private String key;

  public AnonymousAuthenticationProvider(String key) {
    Assert.hasLength(key, "A Key is required");
    this.key = key;
  }

  @Override
  public @Nullable Authentication authenticate(Authentication authentication) throws AuthenticationException {
    if (!supports(authentication.getClass())) {
      return null;
    }
    if (this.key.hashCode() != ((AnonymousAuthenticationToken) authentication).getKeyHash()) {
      throw new BadCredentialsException(this.messages.getMessage("AnonymousAuthenticationProvider.incorrectKey",
              "The presented AnonymousAuthenticationToken does not contain the expected key"));
    }
    return authentication;
  }

  public String getKey() {
    return this.key;
  }

  @Override
  public void setMessageSource(MessageSource messageSource) {
    Assert.notNull(messageSource, "messageSource is required");
    this.messages = new MessageSourceAccessor(messageSource);
  }

  @Override
  public boolean supports(Class<?> authentication) {
    return (AnonymousAuthenticationToken.class.isAssignableFrom(authentication));
  }

}
