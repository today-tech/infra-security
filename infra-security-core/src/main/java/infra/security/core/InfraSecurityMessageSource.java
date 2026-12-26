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

package infra.security.core;

import infra.context.support.MessageSourceAccessor;
import infra.context.support.ResourceBundleMessageSource;

/**
 * The default <code>MessageSource</code> used by INFRA Security.
 * <p>
 * All INFRA Security classes requiring message localization will by default use this
 * class. However, all such classes will also implement <code>MessageSourceAware</code> so
 * that the application context can inject an alternative message source. Therefore this
 * class is only used when the deployment environment has not specified an alternative
 * message source.
 * </p>
 *
 * @author Ben Alex
 */
public class InfraSecurityMessageSource extends ResourceBundleMessageSource {

  public InfraSecurityMessageSource() {
    setBasename("infra.security.messages");
  }

  public static MessageSourceAccessor getAccessor() {
    return new MessageSourceAccessor(new InfraSecurityMessageSource());
  }

}
