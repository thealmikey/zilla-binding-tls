// TODO: license
package io.aklivity.zilla.runtime.binding.tls.internal.types.codec;

import io.aklivity.zilla.runtime.binding.tls.internal.types.ArrayFW;
import io.aklivity.zilla.runtime.binding.tls.internal.types.Flyweight;
import io.aklivity.zilla.runtime.binding.tls.internal.types.String16FW;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.function.Consumer;
import org.agrona.DirectBuffer;
import org.agrona.MutableDirectBuffer;

public final class TlsSniHostNameFW extends Flyweight {
  public static final int FIELD_OFFSET_VALUE = 0;

  private final String16FW valueRO = new String16FW(ByteOrder.BIG_ENDIAN);

  public String16FW value() {
    return valueRO;
  }

  @Override
  public TlsSniHostNameFW wrap(DirectBuffer buffer, int offset, int maxLimit) {
    super.wrap(buffer, offset, maxLimit);
    valueRO.wrap(buffer, offset + FIELD_OFFSET_VALUE, maxLimit);
    checkLimit(limit(), maxLimit);
    return this;
  }

  @Override
  public TlsSniHostNameFW tryWrap(DirectBuffer buffer, int offset, int maxLimit) {
    if (null == super.tryWrap(buffer, offset, maxLimit)) {
      return null;
    }
    if (null == valueRO.tryWrap(buffer, offset + FIELD_OFFSET_VALUE, maxLimit)) {
      return null;
    }
    if (limit() > maxLimit) {
      return null;
    }
    return this;
  }

  @Override
  public int limit() {
    return valueRO.limit();
  }

  @Override
  public String toString() {
    return String.format("TLS_SNI_HOST_NAME [value=%s]", valueRO.asString());
  }

  public static final class Builder extends Flyweight.Builder<TlsSniHostNameFW> {
    private static final int INDEX_VALUE = 0;

    private static final int FIELD_COUNT = 1;

    private final String16FW.Builder valueRW = new String16FW.Builder(ByteOrder.BIG_ENDIAN);

    private int lastFieldSet = -1;

    public Builder() {
      super(new TlsSniHostNameFW());
    }

    private String16FW.Builder value() {
      assert lastFieldSet == INDEX_VALUE - 1;
      return valueRW.wrap(buffer(), limit(), maxLimit());
    }

    public Builder value(String value) {
      String16FW.Builder valueRW = value();
      valueRW.set(value, StandardCharsets.UTF_8);
      lastFieldSet = INDEX_VALUE;
      limit(valueRW.build().limit());
      return this;
    }

    public Builder value(String16FW value) {
      String16FW.Builder valueRW = value();
      valueRW.set(value);
      lastFieldSet = INDEX_VALUE;
      limit(valueRW.build().limit());
      return this;
    }

    public Builder value(DirectBuffer buffer, int offset, int length) {
      String16FW.Builder valueRW = value();
      valueRW.set(buffer, offset, length);
      lastFieldSet = INDEX_VALUE;
      limit(valueRW.build().limit());
      return this;
    }

    public Builder value(Consumer<String16FW.Builder> mutator) {
      String16FW.Builder valueRW = value();
      mutator.accept(valueRW);
      limit(valueRW.build().limit());
      lastFieldSet = INDEX_VALUE;
      return this;
    }

    @Override
    public Builder wrap(MutableDirectBuffer buffer, int offset, int maxLimit) {
      super.wrap(buffer, offset, maxLimit);
      lastFieldSet = -1;
      limit(offset);
      return this;
    }

    @Override
    public Builder wrap(ArrayFW.Builder<?, ?, ?> array) {
      super.wrap(array);
      lastFieldSet = -1;
      return this;
    }

    @Override
    public Builder rewrap() {
      super.rewrap();
      return this;
    }

    @Override
    public Builder set(TlsSniHostNameFW value) {
      super.set(value);
      lastFieldSet = FIELD_COUNT - 1;
      return this;
    }

    @Override
    public TlsSniHostNameFW build() {
      assert lastFieldSet == FIELD_COUNT - 1;
      lastFieldSet = -1;
      return super.build();
    }
  }
}
